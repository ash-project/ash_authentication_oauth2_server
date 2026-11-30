# SPDX-FileCopyrightText: 2026 ash_authentication_oauth2_server contributors <https://github.com/ash-project/ash_authentication_oauth2_server/graphs/contributors>
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Oauth2Server.RevocationFailureTest do
  @moduledoc """
  What happens when the refresh-token resource's `:revoke` action cannot
  revoke a chain, and the verifier's check that the action exists.
  """
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias AshAuthentication.Oauth2Server.{Authorize, PKCE, Register, Token}
  alias AshAuthentication.Oauth2Server.RefreshTokenResource.Verifier
  alias Oauth2ServerTest.{OAuthAuthorizationCode, OAuthClient, OAuthConsent, User}

  defmodule Domain do
    @moduledoc false
    use Ash.Domain, validate_config_inclusion?: false

    resources do
      resource AshAuthentication.Oauth2Server.RevocationFailureTest.RefreshToken
    end
  end

  # The test refresh-token resource, except that `:revoke` always fails, as
  # it would on a database error.
  defmodule RefreshToken do
    @moduledoc false
    use Ash.Resource,
      domain: AshAuthentication.Oauth2Server.RevocationFailureTest.Domain,
      data_layer: Ash.DataLayer.Ets,
      extensions: [AshAuthentication.Oauth2Server.RefreshTokenResource]

    attributes do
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
        change fn changeset, _context -> Ash.Changeset.add_error(changeset, "unavailable") end
      end
    end

    identities do
      identity :by_token_hash, [:token_hash],
        pre_check_with: AshAuthentication.Oauth2Server.RevocationFailureTest.Domain
    end
  end

  defmodule Server do
    @moduledoc false
    use AshAuthentication.Oauth2Server,
      otp_app: :ash_authentication_oauth2_server,
      user_resource: Oauth2ServerTest.User,
      issuer_url: {Oauth2ServerTest.Secrets, []},
      resource_url: {Oauth2ServerTest.Secrets, []},
      signing_secret: {Oauth2ServerTest.Secrets, []},
      client_resource: Oauth2ServerTest.OAuthClient,
      authorization_code_resource: Oauth2ServerTest.OAuthAuthorizationCode,
      refresh_token_resource: AshAuthentication.Oauth2Server.RevocationFailureTest.RefreshToken,
      consent_resource: Oauth2ServerTest.OAuthConsent,
      scopes: ["mcp"],
      dcr_enabled?: true
  end

  @redirect_uri "https://chat.example.com/cb"

  setup do
    for resource <- [OAuthClient, OAuthAuthorizationCode, RefreshToken, OAuthConsent, User] do
      Ash.bulk_destroy!(resource, :destroy, %{}, return_errors?: true)
    end

    user =
      User
      |> Ash.Changeset.for_create(:create, %{email: "alice@example.com"})
      |> Ash.create!()

    {:ok, user: user}
  end

  test "reuse detection returns a server error when the chain can't be revoked", %{user: user} do
    {:ok, client, _body} =
      Register.register(Server, %{
        "client_name" => "Test Client",
        "redirect_uris" => [@redirect_uri],
        "grant_types" => ["authorization_code", "refresh_token"]
      })

    verifier = Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false)

    {:ok, validated} =
      Authorize.validate_request(Server, %{
        "response_type" => "code",
        "client_id" => client.id,
        "redirect_uri" => @redirect_uri,
        "code_challenge" => PKCE.challenge(verifier),
        "code_challenge_method" => "S256",
        "scope" => "mcp",
        "state" => "csrf-state",
        "resource" => Server.resource_url()
      })

    code = Authorize.issue_code!(Server, user, validated)

    {:ok, first} =
      Token.exchange_authorization_code(Server, %{
        "grant_type" => "authorization_code",
        "code" => code.id,
        "redirect_uri" => @redirect_uri,
        "code_verifier" => verifier,
        "client_id" => client.id,
        "resource" => Server.resource_url()
      })

    refresh = fn raw ->
      Token.exchange_refresh_token(Server, %{
        "grant_type" => "refresh_token",
        "refresh_token" => raw,
        "client_id" => client.id,
        "resource" => Server.resource_url()
      })
    end

    {:ok, _second} = refresh.(first.refresh_token)

    log =
      capture_log(fn ->
        assert {:error, :server_error} = refresh.(first.refresh_token)
      end)

    assert log =~ "chain revocation"

    # Nothing was revoked, which is why this can't be reported as `:reuse`.
    assert RefreshToken
           |> Ash.read!(context: %{private: %{ash_authentication?: true}})
           |> Enum.all?(&is_nil(&1.revoked_at))
  end

  describe "verifier" do
    test "accepts a refresh-token resource with a `:revoke` update action" do
      assert :ok = Verifier.verify(Oauth2ServerTest.OAuthRefreshToken.spark_dsl_config())
    end

    test "rejects a refresh-token resource without a `:revoke` action" do
      dsl_state =
        Spark.Dsl.Transformer.remove_entity(
          Oauth2ServerTest.OAuthRefreshToken.spark_dsl_config(),
          [:actions],
          &(&1.name == :revoke)
        )

      assert {:error, %Spark.Error.DslError{message: message}} = Verifier.verify(dsl_state)
      assert message =~ "must declare a `:revoke` update action"
    end
  end
end
