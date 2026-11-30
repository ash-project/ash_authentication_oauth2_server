# SPDX-FileCopyrightText: 2026 ash_authentication_oauth2_server contributors <https://github.com/ash-project/ash_authentication_oauth2_server/graphs/contributors>
#
# SPDX-License-Identifier: MIT

# Test fixtures for the OAuth2Server core. Lives in a self-contained ETS
# domain so it doesn't interact with the Postgres-backed Example resources.

defmodule Oauth2ServerTest.User do
  @moduledoc false
  use Ash.Resource,
    domain: Oauth2ServerTest.Domain,
    data_layer: Ash.DataLayer.Ets

  attributes do
    uuid_v7_primary_key :id
    attribute :email, :ci_string, public?: true, allow_nil?: false
  end

  actions do
    defaults [:read, :destroy]
    create :create, accept: [:email]
  end
end

defmodule Oauth2ServerTest.OAuthClient do
  @moduledoc false
  use Ash.Resource,
    domain: Oauth2ServerTest.Domain,
    data_layer: Ash.DataLayer.Ets,
    extensions: [AshAuthentication.Oauth2Server.ClientResource]

  attributes do
    uuid_v7_primary_key :id
    attribute :client_name, :string, public?: true, allow_nil?: false
    attribute :redirect_uris, {:array, :string}, public?: true, allow_nil?: false, default: []
    attribute :grant_types, {:array, :string}, public?: true, default: ["authorization_code"]
    attribute :response_types, {:array, :string}, public?: true, default: ["code"]
    attribute :token_endpoint_auth_method, :string, public?: true, default: "none"
    attribute :scope, :string, public?: true, default: "mcp"
    attribute :client_secret_hash, :string, public?: true
    attribute :allowed_resources, {:array, :string}, public?: true
    attribute :cimd_url, :string, public?: true
    attribute :last_used_at, :utc_datetime_usec, public?: true
    create_timestamp :inserted_at
    update_timestamp :updated_at
  end

  actions do
    defaults [:read, :destroy]

    update :update do
      accept [
        :grant_types,
        :token_endpoint_auth_method,
        :scope,
        :client_secret_hash,
        :allowed_resources
      ]

      require_atomic? false
    end

    create :register do
      accept [
        :client_name,
        :redirect_uris,
        :grant_types,
        :response_types,
        :token_endpoint_auth_method,
        :scope
      ]
    end

    create :register_client_credentials do
      accept [
        :client_name,
        :redirect_uris,
        :grant_types,
        :response_types,
        :token_endpoint_auth_method,
        :scope,
        :client_secret_hash,
        :allowed_resources
      ]
    end

    create :register_cimd do
      upsert? true
      upsert_identity :by_cimd_url

      accept [
        :cimd_url,
        :client_name,
        :redirect_uris,
        :grant_types,
        :response_types,
        :token_endpoint_auth_method,
        :scope
      ]
    end

    # `:touch` and `:expunge_expired` are supplied by the ClientResource extension.
  end

  identities do
    identity :by_cimd_url, [:cimd_url], pre_check_with: Oauth2ServerTest.Domain
  end
end

defmodule Oauth2ServerTest.OAuthAuthorizationCode do
  @moduledoc false
  use Ash.Resource,
    domain: Oauth2ServerTest.Domain,
    data_layer: Ash.DataLayer.Ets,
    extensions: [AshAuthentication.Oauth2Server.AuthorizationCodeResource]

  attributes do
    uuid_v7_primary_key :id
    attribute :client_id, :uuid_v7, allow_nil?: false, public?: true
    attribute :user_id, :uuid_v7, allow_nil?: false, public?: true
    attribute :redirect_uri, :string, allow_nil?: false, public?: true
    attribute :code_challenge, :string, allow_nil?: false, public?: true
    attribute :scope, :string, allow_nil?: false, public?: true
    attribute :resource_uri, :string, allow_nil?: false, public?: true
    attribute :expires_at, :utc_datetime_usec, allow_nil?: false, public?: true
    attribute :consumed_at, :utc_datetime_usec, public?: true
  end

  actions do
    defaults [:read, :destroy]

    create :create do
      accept [
        :client_id,
        :user_id,
        :redirect_uri,
        :code_challenge,
        :scope,
        :resource_uri,
        :expires_at
      ]
    end

    update :consume do
      accept []

      validate absent(:consumed_at) do
        message "code already used"
      end

      change atomic_update(:consumed_at, expr(now()))
    end
  end
end

defmodule Oauth2ServerTest.RevocationNotifier do
  @moduledoc false
  # Forwards each refresh-token notification to a test process registered
  # as `:revocation_probe`, when there is one. A test can also make it ask
  # for each row's previous values, as a PubSub publication with
  # `previous_values?: true` does.
  use Ash.Notifier

  @impl true
  def requires_original_data?(_resource, _action),
    do: Process.get(:revocation_needs_original_data?, false)

  @impl true
  def notify(notification) do
    if pid = Process.whereis(:revocation_probe), do: send(pid, {:notified, notification})
    :ok
  end
end

defmodule Oauth2ServerTest.OAuthRefreshToken do
  @moduledoc false
  use Ash.Resource,
    domain: Oauth2ServerTest.Domain,
    data_layer: Ash.DataLayer.Ets,
    extensions: [AshAuthentication.Oauth2Server.RefreshTokenResource],
    simple_notifiers: [Oauth2ServerTest.RevocationNotifier]

  attributes do
    # Writable so the Token core can rotate-with-pre-allocated-id atomically.
    uuid_v7_primary_key :id, writable?: true
    attribute :token_hash, :string, allow_nil?: false, public?: true
    attribute :client_id, :uuid_v7, allow_nil?: false, public?: true
    attribute :user_id, :uuid_v7, allow_nil?: false, public?: true
    attribute :scope, :string, allow_nil?: false, public?: true
    attribute :resource_uri, :string, allow_nil?: false, public?: true
    attribute :expires_at, :utc_datetime_usec, allow_nil?: false, public?: true
    attribute :chain_id, :uuid_v7, allow_nil?: false, public?: true
    attribute :generation, :integer, allow_nil?: false, default: 0, public?: true
    attribute :rotated_to_id, :uuid_v7, public?: true
    attribute :rotated_at, :utc_datetime_usec, public?: true
    attribute :revoked_at, :utc_datetime_usec, public?: true
  end

  actions do
    defaults [:read, :destroy]

    create :issue do
      accept [
        :id,
        :chain_id,
        :generation,
        :token_hash,
        :client_id,
        :user_id,
        :scope,
        :resource_uri,
        :expires_at
      ]
    end

    # `require_atomic? false` is necessary on the actions below only because
    # the ETS-backed test identity uses `pre_check_with:`, which attaches a
    # `:before_action` hook that's incompatible with atomic execution.
    # Production-generated resources (Postgres) don't use `pre_check_with`,
    # so the install task generates these actions without this opt-out.
    update :rotate do
      argument :rotated_to_id, :uuid_v7, allow_nil?: false
      accept []
      require_atomic? false

      # The change attaches the atomic filter + sets the attribute. The
      # `RefreshTokenResource` verifier checks for its presence so the
      # contract can't silently be broken by editing the action.
      change AshAuthentication.Oauth2Server.Changes.RotateRefreshToken
    end

    update :revoke do
      accept []
      require_atomic? false
      change set_attribute(:revoked_at, &DateTime.utc_now/0)
    end
  end

  identities do
    identity :by_token_hash, [:token_hash], pre_check_with: Oauth2ServerTest.Domain
  end
end

defmodule Oauth2ServerTest.OAuthConsent do
  @moduledoc false
  use Ash.Resource,
    domain: Oauth2ServerTest.Domain,
    data_layer: Ash.DataLayer.Ets

  attributes do
    uuid_v7_primary_key :id
    attribute :user_id, :uuid_v7, allow_nil?: false, public?: true
    attribute :client_id, :uuid_v7, allow_nil?: false, public?: true
    attribute :scope, :string, allow_nil?: false, public?: true

    attribute :granted_at, :utc_datetime_usec,
      allow_nil?: false,
      public?: true,
      default: &DateTime.utc_now/0
  end

  actions do
    defaults [:read, :destroy]

    create :grant do
      upsert? true
      upsert_identity :by_user_client
      accept [:user_id, :client_id, :scope]
    end
  end

  identities do
    identity :by_user_client, [:user_id, :client_id], pre_check_with: Oauth2ServerTest.Domain
  end
end

defmodule Oauth2ServerTest.Domain do
  @moduledoc false
  use Ash.Domain

  resources do
    resource Oauth2ServerTest.User
    resource Oauth2ServerTest.OAuthClient
    resource Oauth2ServerTest.OAuthAuthorizationCode
    resource Oauth2ServerTest.OAuthRefreshToken
    resource Oauth2ServerTest.OAuthConsent
  end
end

defmodule Oauth2ServerTest.Secrets do
  @moduledoc false
  use AshAuthentication.Secret

  @impl AshAuthentication.Secret
  def secret_for([:issuer_url], _, _, _), do: {:ok, "https://app.example.com"}
  def secret_for([:resource_url], _, _, _), do: {:ok, "https://app.example.com/mcp"}
  def secret_for([:resources, :mcp], _, _, _), do: {:ok, "https://app.example.com/mcp"}
  def secret_for([:resources, :gql], _, _, _), do: {:ok, "https://app.example.com/gql"}

  def secret_for([:signing_secret], _, _, _),
    do: {:ok, "test-signing-secret-test-signing-secret"}

  def secret_for([:initial_access_token], _, _, _),
    do: {:ok, "test-initial-access-token-shhh"}

  def secret_for(_, _, _, _), do: :error
end

defmodule Oauth2ServerTest.Server do
  @moduledoc """
  Authorization-code-oriented test server with the default
  `:supported_grants`, so metadata/smoke tests cover a server without
  `client_credentials`.
  """

  use AshAuthentication.Oauth2Server,
    otp_app: :ash_authentication_oauth2_server,
    user_resource: Oauth2ServerTest.User,
    issuer_url: {Oauth2ServerTest.Secrets, []},
    resource_url: {Oauth2ServerTest.Secrets, []},
    signing_secret: {Oauth2ServerTest.Secrets, []},
    client_resource: Oauth2ServerTest.OAuthClient,
    authorization_code_resource: Oauth2ServerTest.OAuthAuthorizationCode,
    refresh_token_resource: Oauth2ServerTest.OAuthRefreshToken,
    consent_resource: Oauth2ServerTest.OAuthConsent,
    scopes: ["mcp"],
    dcr_enabled?: true
end

defmodule Oauth2ServerTest.ClientSecrets do
  @moduledoc false

  # Thin aliases so existing tests keep calling ClientSecrets.hash/1.
  defdelegate hash(secret), to: AshAuthentication.Oauth2Server.ClientSecret
  defdelegate verify(client, secret), to: AshAuthentication.Oauth2Server.ClientSecret
end

defmodule Oauth2ServerTest.MachineServer do
  @moduledoc """
  Server with every grant, including `client_credentials`, and the default
  `ClientSecret` verification.
  """

  use AshAuthentication.Oauth2Server,
    otp_app: :ash_authentication_oauth2_server,
    user_resource: Oauth2ServerTest.User,
    issuer_url: {Oauth2ServerTest.Secrets, []},
    resource_url: {Oauth2ServerTest.Secrets, []},
    signing_secret: {Oauth2ServerTest.Secrets, []},
    client_resource: Oauth2ServerTest.OAuthClient,
    authorization_code_resource: Oauth2ServerTest.OAuthAuthorizationCode,
    refresh_token_resource: Oauth2ServerTest.OAuthRefreshToken,
    consent_resource: Oauth2ServerTest.OAuthConsent,
    scopes: ["mcp", "my-scope"],
    supported_grants: [:authorization_code, :refresh_token, :client_credentials]
end

defmodule Oauth2ServerTest.MachineServerWithExtras do
  @moduledoc """
  Machine server that merges `extra_access_token_claims`.
  """

  use AshAuthentication.Oauth2Server,
    otp_app: :ash_authentication_oauth2_server,
    user_resource: Oauth2ServerTest.User,
    issuer_url: {Oauth2ServerTest.Secrets, []},
    resource_url: {Oauth2ServerTest.Secrets, []},
    signing_secret: {Oauth2ServerTest.Secrets, []},
    client_resource: Oauth2ServerTest.OAuthClient,
    authorization_code_resource: Oauth2ServerTest.OAuthAuthorizationCode,
    refresh_token_resource: Oauth2ServerTest.OAuthRefreshToken,
    consent_resource: Oauth2ServerTest.OAuthConsent,
    scopes: ["mcp", "my-scope"],
    supported_grants: [:authorization_code, :refresh_token, :client_credentials],
    extra_access_token_claims: {Oauth2ServerTest.ExtraClaims, :for_machine, []}
end

defmodule Oauth2ServerTest.ClientCredentialsOnlyServer do
  @moduledoc """
  A server for machine clients only: `client_credentials` is the one grant,
  so there is no authorization endpoint.
  """

  use AshAuthentication.Oauth2Server,
    otp_app: :ash_authentication_oauth2_server,
    user_resource: Oauth2ServerTest.User,
    issuer_url: {Oauth2ServerTest.Secrets, []},
    resource_url: {Oauth2ServerTest.Secrets, []},
    signing_secret: {Oauth2ServerTest.Secrets, []},
    client_resource: Oauth2ServerTest.OAuthClient,
    authorization_code_resource: Oauth2ServerTest.OAuthAuthorizationCode,
    refresh_token_resource: Oauth2ServerTest.OAuthRefreshToken,
    consent_resource: Oauth2ServerTest.OAuthConsent,
    scopes: ["mcp", "my-scope"],
    supported_grants: [:client_credentials]
end

defmodule Oauth2ServerTest.NoRefreshServer do
  @moduledoc """
  A server with the authorization code grant alone: no refresh tokens are
  issued, and the `refresh_token` grant is unsupported.
  """

  use AshAuthentication.Oauth2Server,
    otp_app: :ash_authentication_oauth2_server,
    user_resource: Oauth2ServerTest.User,
    issuer_url: {Oauth2ServerTest.Secrets, []},
    resource_url: {Oauth2ServerTest.Secrets, []},
    signing_secret: {Oauth2ServerTest.Secrets, []},
    client_resource: Oauth2ServerTest.OAuthClient,
    authorization_code_resource: Oauth2ServerTest.OAuthAuthorizationCode,
    refresh_token_resource: Oauth2ServerTest.OAuthRefreshToken,
    consent_resource: Oauth2ServerTest.OAuthConsent,
    scopes: ["mcp"],
    dcr_enabled?: true,
    supported_grants: [:authorization_code]
end

defmodule Oauth2ServerTest.ExtraClaims do
  @moduledoc false

  def for_machine(client, _claims, _opts) when is_map(client) do
    %{"org_id" => "org-from-extras", "client_name" => client.client_name}
  end

  def for_machine(_, _, _), do: %{}
end

defmodule Oauth2ServerTest.MultiResourceServer do
  @moduledoc """
  Protects two resources on one host, `/mcp` and `/gql`, each with its own
  scope.
  """

  use AshAuthentication.Oauth2Server,
    otp_app: :ash_authentication_oauth2_server,
    user_resource: Oauth2ServerTest.User,
    issuer_url: {Oauth2ServerTest.Secrets, []},
    resources: [
      mcp: [url: {Oauth2ServerTest.Secrets, []}, scopes: ["mcp"]],
      gql: [url: {Oauth2ServerTest.Secrets, []}, scopes: ["gql"]]
    ],
    signing_secret: {Oauth2ServerTest.Secrets, []},
    client_resource: Oauth2ServerTest.OAuthClient,
    authorization_code_resource: Oauth2ServerTest.OAuthAuthorizationCode,
    refresh_token_resource: Oauth2ServerTest.OAuthRefreshToken,
    consent_resource: Oauth2ServerTest.OAuthConsent,
    scopes: ["mcp", "gql"],
    dcr_enabled?: true,
    supported_grants: [:authorization_code, :refresh_token, :client_credentials]
end

defmodule Oauth2ServerTest.GatedServer do
  @moduledoc """
  Identical to `Oauth2ServerTest.Server` but with `:initial_access_token`
  configured, so DCR requires the request to present the matching bearer.
  """

  use AshAuthentication.Oauth2Server,
    otp_app: :ash_authentication_oauth2_server,
    user_resource: Oauth2ServerTest.User,
    issuer_url: {Oauth2ServerTest.Secrets, []},
    resource_url: {Oauth2ServerTest.Secrets, []},
    signing_secret: {Oauth2ServerTest.Secrets, []},
    client_resource: Oauth2ServerTest.OAuthClient,
    authorization_code_resource: Oauth2ServerTest.OAuthAuthorizationCode,
    refresh_token_resource: Oauth2ServerTest.OAuthRefreshToken,
    consent_resource: Oauth2ServerTest.OAuthConsent,
    initial_access_token: {Oauth2ServerTest.Secrets, []},
    scopes: ["mcp"],
    dcr_enabled?: true
end

defmodule Oauth2ServerTest.DcrDisabledServer do
  @moduledoc """
  Default configuration — `dcr_enabled?` defaults to false. Used to test
  that `POST /oauth/register` is gated off and that the metadata document
  omits `registration_endpoint`.
  """

  use AshAuthentication.Oauth2Server,
    otp_app: :ash_authentication_oauth2_server,
    user_resource: Oauth2ServerTest.User,
    issuer_url: {Oauth2ServerTest.Secrets, []},
    resource_url: {Oauth2ServerTest.Secrets, []},
    signing_secret: {Oauth2ServerTest.Secrets, []},
    client_resource: Oauth2ServerTest.OAuthClient,
    authorization_code_resource: Oauth2ServerTest.OAuthAuthorizationCode,
    refresh_token_resource: Oauth2ServerTest.OAuthRefreshToken,
    consent_resource: Oauth2ServerTest.OAuthConsent,
    scopes: ["mcp"]
end

defmodule Oauth2ServerTest.UnenforcedScopesServer do
  @moduledoc """
  Identical to `Oauth2ServerTest.Server` but with `enforce_scopes?: false`,
  so any requested scope is accepted at `/authorize`.
  """

  use AshAuthentication.Oauth2Server,
    otp_app: :ash_authentication_oauth2_server,
    user_resource: Oauth2ServerTest.User,
    issuer_url: {Oauth2ServerTest.Secrets, []},
    resource_url: {Oauth2ServerTest.Secrets, []},
    signing_secret: {Oauth2ServerTest.Secrets, []},
    client_resource: Oauth2ServerTest.OAuthClient,
    authorization_code_resource: Oauth2ServerTest.OAuthAuthorizationCode,
    refresh_token_resource: Oauth2ServerTest.OAuthRefreshToken,
    consent_resource: Oauth2ServerTest.OAuthConsent,
    scopes: ["mcp"],
    enforce_scopes?: false,
    dcr_enabled?: true
end

defmodule Oauth2ServerTest.StubFetcher do
  @moduledoc """
  Test fetcher for Client ID Metadata Documents — no network. Tests
  register canned responses per URL with `stub/2` (application env, so it
  works across the router's plug pipeline too).
  """

  @behaviour AshAuthentication.Oauth2Server.CIMD.Fetcher

  @env_key :cimd_stub_documents

  @doc "Register a canned response for `url`."
  def stub(url, response) do
    stubs = Application.get_env(:ash_authentication_oauth2_server, @env_key, %{})

    Application.put_env(
      :ash_authentication_oauth2_server,
      @env_key,
      Map.put(stubs, url, response)
    )
  end

  @doc "Remove all canned responses."
  def clear do
    Application.delete_env(:ash_authentication_oauth2_server, @env_key)
  end

  @impl true
  def fetch(url, _opts) do
    :ash_authentication_oauth2_server
    |> Application.get_env(@env_key, %{})
    |> Map.get(url)
    |> case do
      nil -> {:error, :not_stubbed}
      {:error, _} = error -> error
      %{document: _document, cache_ttl: _ttl} = response -> {:ok, response}
      document when is_map(document) -> {:ok, %{document: document, cache_ttl: 0}}
    end
  end
end

defmodule Oauth2ServerTest.CimdServer do
  @moduledoc """
  Identical to `Oauth2ServerTest.Server` but with Client ID Metadata
  Documents enabled, resolving documents through the no-network
  `Oauth2ServerTest.StubFetcher`.
  """

  use AshAuthentication.Oauth2Server,
    otp_app: :ash_authentication_oauth2_server,
    user_resource: Oauth2ServerTest.User,
    issuer_url: {Oauth2ServerTest.Secrets, []},
    resource_url: {Oauth2ServerTest.Secrets, []},
    signing_secret: {Oauth2ServerTest.Secrets, []},
    client_resource: Oauth2ServerTest.OAuthClient,
    authorization_code_resource: Oauth2ServerTest.OAuthAuthorizationCode,
    refresh_token_resource: Oauth2ServerTest.OAuthRefreshToken,
    consent_resource: Oauth2ServerTest.OAuthConsent,
    scopes: ["mcp"],
    dcr_enabled?: true,
    cimd_enabled?: true,
    cimd_fetcher: Oauth2ServerTest.StubFetcher
end

defmodule Oauth2ServerTest.ScopeProvider do
  @moduledoc """
  Test stub used by `Oauth2ServerTest.DynamicScopesServer` to exercise
  the `{Module, function, args}` form of the `:scopes` option.
  """

  @doc "Returns the dynamically-computed scope catalogue."
  @spec list_scopes() :: [String.t()]
  def list_scopes, do: ["mcp", "dynamic.scope"]
end

defmodule Oauth2ServerTest.DynamicScopesServer do
  @moduledoc """
  Uses an MFA tuple for `:scopes`, so the catalogue is computed by
  calling `Oauth2ServerTest.ScopeProvider.list_scopes/0`.
  """

  use AshAuthentication.Oauth2Server,
    otp_app: :ash_authentication_oauth2_server,
    user_resource: Oauth2ServerTest.User,
    issuer_url: {Oauth2ServerTest.Secrets, []},
    resource_url: {Oauth2ServerTest.Secrets, []},
    signing_secret: {Oauth2ServerTest.Secrets, []},
    client_resource: Oauth2ServerTest.OAuthClient,
    authorization_code_resource: Oauth2ServerTest.OAuthAuthorizationCode,
    refresh_token_resource: Oauth2ServerTest.OAuthRefreshToken,
    consent_resource: Oauth2ServerTest.OAuthConsent,
    scopes: {Oauth2ServerTest.ScopeProvider, :list_scopes, []},
    dcr_enabled?: true
end

# ── Tenant-aware fixtures ────────────────────────────────────────────────
#
# All five resources opt into attribute-based multitenancy on `:org_id`.
# Used by the multitenancy test to confirm tenants are threaded through
# every protocol-core call, baked into the access token, and restored
# from the JWT on the resource side.

defmodule Oauth2ServerTest.TenantedUser do
  @moduledoc false
  use Ash.Resource,
    domain: Oauth2ServerTest.TenantedDomain,
    data_layer: Ash.DataLayer.Ets

  multitenancy do
    strategy :attribute
    attribute :org_id
    global? true
  end

  attributes do
    uuid_v7_primary_key :id
    attribute :org_id, :string, public?: true, allow_nil?: false
    attribute :email, :ci_string, public?: true, allow_nil?: false
  end

  actions do
    defaults [:read, :destroy]
    create :create, accept: [:org_id, :email]
  end
end

defmodule Oauth2ServerTest.TenantedOAuthClient do
  @moduledoc false
  use Ash.Resource,
    domain: Oauth2ServerTest.TenantedDomain,
    data_layer: Ash.DataLayer.Ets

  multitenancy do
    strategy :attribute
    attribute :org_id
    global? true
  end

  attributes do
    uuid_v7_primary_key :id
    attribute :org_id, :string, public?: true, allow_nil?: false
    attribute :client_name, :string, public?: true, allow_nil?: false
    attribute :redirect_uris, {:array, :string}, public?: true, allow_nil?: false, default: []
    attribute :grant_types, {:array, :string}, public?: true, default: ["authorization_code"]
    attribute :response_types, {:array, :string}, public?: true, default: ["code"]
    attribute :token_endpoint_auth_method, :string, public?: true, default: "none"
    attribute :scope, :string, public?: true, default: "mcp"
    attribute :last_used_at, :utc_datetime_usec, public?: true
    create_timestamp :inserted_at
    update_timestamp :updated_at
  end

  actions do
    defaults [:read, :destroy]

    create :register do
      accept [
        :client_name,
        :redirect_uris,
        :grant_types,
        :response_types,
        :token_endpoint_auth_method,
        :scope
      ]
    end

    update :touch do
      accept []
      change atomic_update(:last_used_at, expr(now()))
    end
  end
end

defmodule Oauth2ServerTest.TenantedOAuthAuthorizationCode do
  @moduledoc false
  use Ash.Resource,
    domain: Oauth2ServerTest.TenantedDomain,
    data_layer: Ash.DataLayer.Ets,
    extensions: [AshAuthentication.Oauth2Server.AuthorizationCodeResource]

  multitenancy do
    strategy :attribute
    attribute :org_id
    global? true
  end

  attributes do
    uuid_v7_primary_key :id
    attribute :org_id, :string, public?: true, allow_nil?: false
    attribute :client_id, :uuid_v7, allow_nil?: false, public?: true
    attribute :user_id, :uuid_v7, allow_nil?: false, public?: true
    attribute :redirect_uri, :string, allow_nil?: false, public?: true
    attribute :code_challenge, :string, allow_nil?: false, public?: true
    attribute :scope, :string, allow_nil?: false, public?: true
    attribute :resource_uri, :string, allow_nil?: false, public?: true
    attribute :expires_at, :utc_datetime_usec, allow_nil?: false, public?: true
    attribute :consumed_at, :utc_datetime_usec, public?: true
  end

  actions do
    defaults [:read, :destroy]

    create :create do
      accept [
        :client_id,
        :user_id,
        :redirect_uri,
        :code_challenge,
        :scope,
        :resource_uri,
        :expires_at
      ]
    end

    update :consume do
      accept []

      validate absent(:consumed_at) do
        message "code already used"
      end

      change atomic_update(:consumed_at, expr(now()))
    end
  end
end

defmodule Oauth2ServerTest.TenantedOAuthRefreshToken do
  @moduledoc false
  use Ash.Resource,
    domain: Oauth2ServerTest.TenantedDomain,
    data_layer: Ash.DataLayer.Ets,
    extensions: [AshAuthentication.Oauth2Server.RefreshTokenResource]

  multitenancy do
    strategy :attribute
    attribute :org_id
    global? true
  end

  attributes do
    uuid_v7_primary_key :id, writable?: true
    attribute :org_id, :string, public?: true, allow_nil?: false
    attribute :token_hash, :string, allow_nil?: false, public?: true
    attribute :client_id, :uuid_v7, allow_nil?: false, public?: true
    attribute :user_id, :uuid_v7, allow_nil?: false, public?: true
    attribute :scope, :string, allow_nil?: false, public?: true
    attribute :resource_uri, :string, allow_nil?: false, public?: true
    attribute :expires_at, :utc_datetime_usec, allow_nil?: false, public?: true
    attribute :chain_id, :uuid_v7, allow_nil?: false, public?: true
    attribute :generation, :integer, allow_nil?: false, default: 0, public?: true
    attribute :rotated_to_id, :uuid_v7, public?: true
    attribute :rotated_at, :utc_datetime_usec, public?: true
    attribute :revoked_at, :utc_datetime_usec, public?: true
  end

  actions do
    defaults [:read, :destroy]

    create :issue do
      accept [
        :id,
        :chain_id,
        :generation,
        :token_hash,
        :client_id,
        :user_id,
        :scope,
        :resource_uri,
        :expires_at
      ]
    end

    # See `Oauth2ServerTest.OAuthRefreshToken` for why `require_atomic? false`
    # is set here — ETS identity `pre_check_with:` adds an incompatible hook.
    update :rotate do
      argument :rotated_to_id, :uuid_v7, allow_nil?: false
      accept []
      require_atomic? false
      change AshAuthentication.Oauth2Server.Changes.RotateRefreshToken
    end

    update :revoke do
      accept []
      require_atomic? false
      change set_attribute(:revoked_at, &DateTime.utc_now/0)
    end
  end

  identities do
    identity :by_token_hash, [:token_hash], pre_check_with: Oauth2ServerTest.TenantedDomain
  end
end

defmodule Oauth2ServerTest.TenantedOAuthConsent do
  @moduledoc false
  use Ash.Resource,
    domain: Oauth2ServerTest.TenantedDomain,
    data_layer: Ash.DataLayer.Ets

  multitenancy do
    strategy :attribute
    attribute :org_id
    global? true
  end

  attributes do
    uuid_v7_primary_key :id
    attribute :org_id, :string, public?: true, allow_nil?: false
    attribute :user_id, :uuid_v7, allow_nil?: false, public?: true
    attribute :client_id, :uuid_v7, allow_nil?: false, public?: true
    attribute :scope, :string, allow_nil?: false, public?: true

    attribute :granted_at, :utc_datetime_usec,
      allow_nil?: false,
      public?: true,
      default: &DateTime.utc_now/0
  end

  actions do
    defaults [:read, :destroy]

    create :grant do
      upsert? true
      upsert_identity :by_user_client
      accept [:user_id, :client_id, :scope]
    end
  end

  identities do
    identity :by_user_client, [:user_id, :client_id],
      pre_check_with: Oauth2ServerTest.TenantedDomain
  end
end

defmodule Oauth2ServerTest.TenantedDomain do
  @moduledoc false
  use Ash.Domain

  resources do
    resource Oauth2ServerTest.TenantedUser
    resource Oauth2ServerTest.TenantedOAuthClient
    resource Oauth2ServerTest.TenantedOAuthAuthorizationCode
    resource Oauth2ServerTest.TenantedOAuthRefreshToken
    resource Oauth2ServerTest.TenantedOAuthConsent
  end
end

defmodule Oauth2ServerTest.TenantedServer do
  @moduledoc """
  Server pointed at the tenant-aware resources, so multitenancy tests
  can exercise tenant threading through every protocol path.
  """

  use AshAuthentication.Oauth2Server,
    otp_app: :ash_authentication_oauth2_server,
    user_resource: Oauth2ServerTest.TenantedUser,
    issuer_url: {Oauth2ServerTest.Secrets, []},
    resource_url: {Oauth2ServerTest.Secrets, []},
    signing_secret: {Oauth2ServerTest.Secrets, []},
    client_resource: Oauth2ServerTest.TenantedOAuthClient,
    authorization_code_resource: Oauth2ServerTest.TenantedOAuthAuthorizationCode,
    refresh_token_resource: Oauth2ServerTest.TenantedOAuthRefreshToken,
    consent_resource: Oauth2ServerTest.TenantedOAuthConsent,
    scopes: ["mcp"],
    dcr_enabled?: true
end
