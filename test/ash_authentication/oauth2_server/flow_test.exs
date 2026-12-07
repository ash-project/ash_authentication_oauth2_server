# SPDX-FileCopyrightText: 2026 ash_authentication_oauth2_server contributors <https://github.com/ash-project/ash_authentication_oauth2_server/graphs/contributors>
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Oauth2Server.FlowTest do
  @moduledoc """
  End-to-end protocol-level flow test.

  Exercises Authorize → consume code → Token (auth_code grant) → Token
  (refresh grant) → Token (refresh reuse → chain revocation) against real
  Ash resources backed by ETS, with no Plug or HTTP layer in the picture.
  """
  use ExUnit.Case, async: false

  alias AshAuthentication.Oauth2Server.{Authorize, Jwt, PKCE, Register, Token}
  alias Oauth2ServerTest.Server

  alias Oauth2ServerTest.{
    OAuthAuthorizationCode,
    OAuthClient,
    OAuthConsent,
    OAuthRefreshToken,
    User
  }

  require Ash.Query

  setup do
    # Clear ETS between tests; ETS data layer persists across tests by default.
    for resource <- [OAuthClient, OAuthAuthorizationCode, OAuthRefreshToken, OAuthConsent, User] do
      Ash.bulk_destroy!(resource, :destroy, %{}, return_errors?: true)
    end

    user =
      User
      |> Ash.Changeset.for_create(:create, %{email: "alice@example.com"})
      |> Ash.create!()

    {:ok, user: user}
  end

  defp register_client(redirect_uri \\ "https://chat.example.com/cb") do
    {:ok, client, body} =
      Register.register(Server, %{
        "client_name" => "Test Client",
        "redirect_uris" => [redirect_uri],
        "grant_types" => ["authorization_code", "refresh_token"]
      })

    {client, body}
  end

  defp pkce_pair do
    verifier = Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false)
    {verifier, PKCE.challenge(verifier)}
  end

  defp authorize_params(client, code_challenge, redirect_uri) do
    %{
      "response_type" => "code",
      "client_id" => client.id,
      "redirect_uri" => redirect_uri,
      "code_challenge" => code_challenge,
      "code_challenge_method" => "S256",
      "scope" => "mcp",
      "state" => "csrf-state",
      "resource" => Server.resource_url()
    }
  end

  describe "Register (DCR)" do
    test "rejects an unsupported requested method even when CIMD capabilities include none" do
      assert {:error, "invalid_client_metadata", "unsupported token_endpoint_auth_method"} =
               Register.register(Server, %{
                 "client_name" => "Confidential client",
                 "redirect_uris" => ["https://app.example.com/cb"],
                 "token_endpoint_auth_method" => "private_key_jwt",
                 "token_endpoint_auth_methods_supported" => ["none", "private_key_jwt"]
               })
    end

    test "happy path returns client + body" do
      {client, body} = register_client()

      assert client.client_name == "Test Client"
      assert client.redirect_uris == ["https://chat.example.com/cb"]
      assert client.grant_types == ["authorization_code", "refresh_token"]
      assert client.token_endpoint_auth_method == "none"
      assert body["client_id"] == client.id
      assert body["scope"] == "mcp"
      refute Map.has_key?(body, "client_secret")
    end

    test "rejects missing redirect_uris" do
      assert {:error, "invalid_client_metadata", _} =
               Register.register(Server, %{"client_name" => "X"})
    end

    test "rejects http non-localhost redirects" do
      assert {:error, "invalid_redirect_uri", _} =
               Register.register(Server, %{
                 "client_name" => "X",
                 "redirect_uris" => ["http://attacker.example.com/cb"]
               })
    end

    test "accepts http localhost" do
      assert {:ok, _, _} =
               Register.register(Server, %{
                 "client_name" => "Local",
                 "redirect_uris" => ["http://localhost:4000/cb"]
               })
    end

    test "rejects non-string client_name with a clean DCR error" do
      assert {:error, "invalid_client_metadata", desc} =
               Register.register(Server, %{
                 "client_name" => 1234,
                 "redirect_uris" => ["https://app.example.com/cb"]
               })

      assert desc =~ "client_name"
    end

    test "open server ignores any presented initial access token" do
      # Server has no initial_access_token configured — presenting one
      # is a no-op rather than an error.
      assert {:ok, _, _} =
               Register.register(
                 Server,
                 %{"client_name" => "X", "redirect_uris" => ["https://app.example.com/cb"]},
                 initial_access_token: "anything"
               )
    end

    test "gated server rejects registration without an initial access token" do
      # RFC 6750 §3.1 — a request without authentication (the
      # controller must emit 401 with WWW-Authenticate), not a
      # `invalid_client_metadata` 400.
      assert {:error, :missing_initial_access_token} =
               Register.register(Oauth2ServerTest.GatedServer, %{
                 "client_name" => "X",
                 "redirect_uris" => ["https://app.example.com/cb"]
               })
    end

    test "gated server rejects a wrong initial access token" do
      assert {:error, :invalid_initial_access_token} =
               Register.register(
                 Oauth2ServerTest.GatedServer,
                 %{"client_name" => "X", "redirect_uris" => ["https://app.example.com/cb"]},
                 initial_access_token: "wrong-token"
               )
    end

    test "server with dcr_enabled?: false rejects all registrations" do
      assert {:error, :dcr_disabled} =
               Register.register(Oauth2ServerTest.DcrDisabledServer, %{
                 "client_name" => "X",
                 "redirect_uris" => ["https://app.example.com/cb"]
               })
    end

    test "gated server accepts registration with the correct initial access token" do
      assert {:ok, _client, body} =
               Register.register(
                 Oauth2ServerTest.GatedServer,
                 %{"client_name" => "Trusted", "redirect_uris" => ["https://app.example.com/cb"]},
                 initial_access_token: "test-initial-access-token-shhh"
               )

      assert body["client_name"] == "Trusted"
    end
  end

  describe "Authorize.validate_request/2" do
    test "happy path returns the validated request", %{user: _user} do
      {client, _} = register_client()
      {_verifier, challenge} = pkce_pair()
      params = authorize_params(client, challenge, "https://chat.example.com/cb")

      assert {:ok, validated} = Authorize.validate_request(Server, params)
      assert validated.client.id == client.id
      assert validated.scope == "mcp"
      assert validated.code_challenge == challenge
    end

    test "rejects unknown client_id" do
      {_verifier, challenge} = pkce_pair()

      params =
        authorize_params(%{id: Ash.UUIDv7.generate()}, challenge, "https://chat.example.com/cb")

      assert {:error, :bad_client, "invalid_client", _} =
               Authorize.validate_request(Server, params)
    end

    test "validates the client and redirect_uri before any other error (OAuth 2.1 §4.1.2.1)" do
      {client, _} = register_client()
      {_, challenge} = pkce_pair()

      unknown_client =
        %{id: Ash.UUIDv7.generate()}
        |> authorize_params(challenge, "https://chat.example.com/cb")
        |> Map.put("response_type", "token")

      assert {:error, :bad_client, "invalid_client", _} =
               Authorize.validate_request(Server, unknown_client)

      bad_redirect =
        client
        |> authorize_params(challenge, "https://attacker.example.com/cb")
        |> Map.put("response_type", "token")

      assert {:error, :bad_redirect_uri} = Authorize.validate_request(Server, bad_redirect)
    end

    test "a parameter that is not a string is invalid_request, not omitted" do
      {client, _} = register_client()
      {_, challenge} = pkce_pair()
      params = authorize_params(client, challenge, "https://chat.example.com/cb")

      for key <- ["resource", "scope", "state"] do
        assert {:error, "invalid_request", _} =
                 Authorize.validate_request(Server, Map.put(params, key, %{"x" => "y"}))
      end
    end

    test "redirect_uri defaults to the only registered one (OAuth 2.1 §2.3.2)" do
      {client, _} = register_client("https://chat.example.com/cb")
      {_, challenge} = pkce_pair()

      params =
        client
        |> authorize_params(challenge, "https://chat.example.com/cb")
        |> Map.delete("redirect_uri")

      assert {:ok, %{redirect_uri: "https://chat.example.com/cb"}} =
               Authorize.validate_request(Server, params)

      {:ok, two_uris, _} =
        Register.register(Server, %{
          "client_name" => "Two",
          "redirect_uris" => ["https://chat.example.com/cb", "https://chat.example.com/other"]
        })

      assert {:error, :bad_redirect_uri} =
               Authorize.validate_request(Server, %{params | "client_id" => two_uris.id})

      assert {:ok, "https://chat.example.com/cb"} = Authorize.error_redirect_uri(Server, params)

      assert :error =
               Authorize.error_redirect_uri(Server, %{params | "client_id" => two_uris.id})

      assert :error =
               Authorize.error_redirect_uri(
                 Server,
                 Map.put(params, "redirect_uri", "https://attacker.example.com/cb")
               )

      assert :error = Authorize.error_redirect_uri(Server, Map.delete(params, "client_id"))

      malformed = Map.put(params, "redirect_uri", %{"x" => "y"})
      assert {:error, :bad_redirect_uri} = Authorize.validate_request(Server, malformed)
      assert :error = Authorize.error_redirect_uri(Server, malformed)
    end

    test "error_description stays inside the allowed character set (OAuth 2.1 §4.1.2.1)" do
      {client, _} = register_client()
      {_, challenge} = pkce_pair()
      params = authorize_params(client, challenge, "https://chat.example.com/cb")

      for scope <- ["unknown.scope", ~s|bad"scope|, "bad\\scope", "bäd"] do
        assert {:error, "invalid_scope", desc} =
                 Authorize.validate_request(Server, %{params | "scope" => scope})

        assert desc =~ ~r/\A[\x20-\x21\x23-\x5B\x5D-\x7E]*\z/
      end
    end

    test "a missing scope is invalid_scope (OAuth 2.1 §1.4.1)" do
      {client, _} = register_client()
      {_, challenge} = pkce_pair()

      params =
        client
        |> authorize_params(challenge, "https://chat.example.com/cb")
        |> Map.delete("scope")

      assert {:error, "invalid_scope", _} = Authorize.validate_request(Server, params)
    end

    test "reports a malformed request before an unsupported value" do
      {client, _} = register_client()
      {_, challenge} = pkce_pair()

      params =
        client
        |> authorize_params(challenge, "https://chat.example.com/cb")
        |> Map.merge(%{"response_type" => "token", "resource" => "https://other.example.com"})

      assert {:error, "unsupported_response_type", _} = Authorize.validate_request(Server, params)

      assert {:error, "invalid_request", _} =
               Authorize.validate_request(Server, Map.delete(params, "code_challenge"))

      assert {:error, "invalid_request", _} =
               Authorize.validate_request(Server, Map.delete(params, "response_type"))
    end

    test "rejects mismatched redirect_uri without leaking via redirect" do
      {client, _} = register_client()
      {_, challenge} = pkce_pair()
      params = authorize_params(client, challenge, "https://attacker.example.com/cb")

      assert {:error, :bad_redirect_uri} = Authorize.validate_request(Server, params)
    end

    test "redirect_uri must match the registered value byte-for-byte (RFC 9700 §4.1)" do
      {client, _} = register_client("https://chat.example.com/cb")
      {_, challenge} = pkce_pair()

      # Equivalent-but-not-identical URIs are rejected — no trailing-slash,
      # case, default-port, or fragment equivalence.
      for incoming <- [
            "https://chat.example.com/cb/",
            "HTTPS://CHAT.EXAMPLE.COM/cb",
            "https://chat.example.com:443/cb",
            "https://chat.example.com/cb#frag"
          ] do
        params = authorize_params(client, challenge, incoming)
        assert {:error, :bad_redirect_uri} = Authorize.validate_request(Server, params)
      end

      # The exact registered value passes.
      params = authorize_params(client, challenge, "https://chat.example.com/cb")
      assert {:ok, _} = Authorize.validate_request(Server, params)
    end

    test "loopback IP literal redirects match with any port (RFC 8252 §7.3)" do
      {client, _} = register_client("http://127.0.0.1:6274/callback")
      {_, challenge} = pkce_pair()

      # Same loopback host/scheme/path, different (ephemeral) port — allowed.
      params = authorize_params(client, challenge, "http://127.0.0.1:50163/callback")
      assert {:ok, _} = Authorize.validate_request(Server, params)

      # Everything else about the URI must still match exactly.
      for incoming <- [
            # different path
            "http://127.0.0.1:50163/other",
            # different scheme
            "https://127.0.0.1:50163/callback",
            # different loopback host — no cross-host matching
            "http://localhost:50163/callback"
          ] do
        params = authorize_params(client, challenge, incoming)
        assert {:error, :bad_redirect_uri} = Authorize.validate_request(Server, params)
      end
    end

    test "loopback `localhost` redirects match with any port too" do
      # Several real-world native/CLI OAuth clients (e.g. Claude Code)
      # always redirect to `localhost`, never the IP literal, even when
      # their own client metadata advertises support for both.
      {client, _} = register_client("http://localhost:6274/callback")
      {_, challenge} = pkce_pair()

      params = authorize_params(client, challenge, "http://localhost:50163/callback")
      assert {:ok, _} = Authorize.validate_request(Server, params)

      for incoming <- [
            "http://localhost:50163/other",
            "https://localhost:50163/callback",
            "http://127.0.0.1:50163/callback"
          ] do
        params = authorize_params(client, challenge, incoming)
        assert {:error, :bad_redirect_uri} = Authorize.validate_request(Server, params)
      end
    end

    test "accepts a scope that's a subset of the server's catalogue" do
      # Server is configured with scopes: ["mcp"]; requesting "mcp" alone is fine.
      {client, _} = register_client()
      {_, challenge} = pkce_pair()
      params = authorize_params(client, challenge, "https://chat.example.com/cb")

      assert {:ok, _} = Authorize.validate_request(Server, params)
    end

    test "rejects a scope that includes a value outside the server's catalogue" do
      {client, _} = register_client()
      {_, challenge} = pkce_pair()

      params =
        client
        |> authorize_params(challenge, "https://chat.example.com/cb")
        |> Map.put("scope", "mcp admin")

      assert {:error, "invalid_scope", desc} = Authorize.validate_request(Server, params)
      assert desc =~ "admin"
    end

    test "resolves a scope catalogue from an MFA tuple" do
      # DynamicScopesServer's :scopes is {ScopeProvider, :list_scopes, []}.
      # The catalogue is ["mcp", "dynamic.scope"]; "dynamic.scope" alone
      # should be acceptable.
      {:ok, client, _} =
        Register.register(Oauth2ServerTest.DynamicScopesServer, %{
          "client_name" => "X",
          "redirect_uris" => ["https://chat.example.com/cb"]
        })

      {_, challenge} = pkce_pair()

      params =
        client
        |> authorize_params(challenge, "https://chat.example.com/cb")
        |> Map.put("scope", "dynamic.scope")

      assert {:ok, _} =
               Authorize.validate_request(Oauth2ServerTest.DynamicScopesServer, params)

      # And a scope OUTSIDE the dynamically-resolved list still gets rejected.
      bad =
        client
        |> authorize_params(challenge, "https://chat.example.com/cb")
        |> Map.put("scope", "not.in.catalogue")

      assert {:error, "invalid_scope", _} =
               Authorize.validate_request(Oauth2ServerTest.DynamicScopesServer, bad)
    end

    test "with enforce_scopes?: false, accepts scopes outside the catalogue" do
      # Register against the unenforced server using its own client resource
      # (same resource — multiple servers can share the OAuthClient table in
      # tests).
      {:ok, client, _body} =
        Register.register(Oauth2ServerTest.UnenforcedScopesServer, %{
          "client_name" => "X",
          "redirect_uris" => ["https://chat.example.com/cb"]
        })

      {_, challenge} = pkce_pair()

      params =
        client
        |> authorize_params(challenge, "https://chat.example.com/cb")
        |> Map.put("scope", "mcp admin custom:foo")

      assert {:ok, %{scope: "mcp admin custom:foo"}} =
               Authorize.validate_request(Oauth2ServerTest.UnenforcedScopesServer, params)
    end

    test "rejects code_challenge_method=plain (S256 only)" do
      {client, _} = register_client()
      {_, challenge} = pkce_pair()

      params =
        client
        |> authorize_params(challenge, "https://chat.example.com/cb")
        |> Map.put("code_challenge_method", "plain")

      assert {:error, "invalid_request", _} = Authorize.validate_request(Server, params)
    end

    test "rejects mismatched resource (audience binding)" do
      {client, _} = register_client()
      {_, challenge} = pkce_pair()

      params =
        client
        |> authorize_params(challenge, "https://chat.example.com/cb")
        |> Map.put("resource", "https://attacker.example.com/")

      assert {:error, "invalid_target", desc} = Authorize.validate_request(Server, params)
      # Echoes the expected URL (server-controlled) so clients can debug;
      # does NOT echo the user-supplied resource value back.
      assert desc =~ Server.resource_url()
      refute desc =~ "attacker.example.com"
    end
  end

  describe "consent" do
    test "consented?/4 false until granted, true after, scope-superset matters", %{user: user} do
      {client, _} = register_client()

      refute Authorize.consented?(Server, user, client, "mcp")

      Authorize.grant_consent!(Server, user, client, "mcp")
      assert Authorize.consented?(Server, user, client, "mcp")

      # asking for a wider scope than was granted should fail
      refute Authorize.consented?(Server, user, client, "mcp admin")
    end
  end

  describe "access token lifetime per client" do
    defp set_lifetime(client, lifetime) do
      client
      |> Ash.Changeset.for_update(:set_access_token_lifetime, %{access_token_lifetime: lifetime})
      |> Ash.update()
    end

    defp code_grant(client, user) do
      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      Token.exchange_authorization_code(Server, %{
        "grant_type" => "authorization_code",
        "code" => code.id,
        "redirect_uri" => "https://chat.example.com/cb",
        "code_verifier" => verifier,
        "client_id" => client.id,
        "resource" => Server.resource_url()
      })
    end

    defp lifetime_of(access_token) do
      {:ok, claims} = Jwt.verify(Server, access_token)
      claims["exp"] - claims["iat"]
    end

    test "a client's own lifetime applies to both grants and to expires_in", %{user: user} do
      {client, _} = register_client()
      {:ok, client} = set_lifetime(client, Duration.new!(minute: 10))
      refute Server.access_token_lifetime() == 600

      assert {:ok, first} = code_grant(client, user)
      assert first.expires_in == 600
      assert lifetime_of(first.access_token) == 600

      assert {:ok, second} =
               Token.exchange_refresh_token(Server, %{
                 "grant_type" => "refresh_token",
                 "refresh_token" => first.refresh_token,
                 "client_id" => client.id,
                 "resource" => Server.resource_url()
               })

      assert second.expires_in == 600
      assert lifetime_of(second.access_token) == 600
    end

    test "a client without its own lifetime gets the server's", %{user: user} do
      {client, _} = register_client()
      assert is_nil(client.access_token_lifetime)

      assert {:ok, response} = code_grant(client, user)
      assert response.expires_in == Server.access_token_lifetime()
      assert lifetime_of(response.access_token) == Server.access_token_lifetime()
    end

    test "the documented validation bounds the lifetime" do
      {client, _} = register_client()

      for too_short_or_long <- [Duration.new!(second: 30), Duration.new!(week: 1)] do
        assert {:error, %Ash.Error.Invalid{errors: [%{field: :access_token_lifetime}]}} =
                 set_lifetime(client, too_short_or_long)
      end

      assert {:ok, %{access_token_lifetime: %Duration{hour: 2}}} =
               set_lifetime(client, Duration.new!(hour: 2))
    end

    test "dynamic client registration cannot set a lifetime" do
      {:ok, client, body} =
        Register.register(Server, %{
          "client_name" => "Greedy Client",
          "redirect_uris" => ["https://chat.example.com/cb"],
          "access_token_lifetime" => 31_536_000
        })

      assert is_nil(client.access_token_lifetime)
      refute Map.has_key?(body, "access_token_lifetime")
    end
  end

  describe "authorization_code grant" do
    test "round-trip: validate → issue code → exchange for tokens", %{user: user} do
      {client, _} = register_client()
      {verifier, challenge} = pkce_pair()
      auth_params = authorize_params(client, challenge, "https://chat.example.com/cb")

      {:ok, validated} = Authorize.validate_request(Server, auth_params)
      code_record = Authorize.issue_code!(Server, user, validated)
      raw_code = Authorize.get_raw_code(code_record)

      assert is_binary(raw_code)
      assert code_record.id != raw_code
      assert code_record.code_hash == Authorize.hash_code(raw_code)

      token_params = %{
        "grant_type" => "authorization_code",
        "code" => raw_code,
        "redirect_uri" => "https://chat.example.com/cb",
        "code_verifier" => verifier,
        "client_id" => client.id,
        "resource" => Server.resource_url()
      }

      # Presenting the database record ID instead of raw code is rejected
      assert {:error, :invalid_code} =
               Token.exchange_authorization_code(
                 Server,
                 %{token_params | "code" => code_record.id}
               )

      assert {:ok, response} = Token.exchange_authorization_code(Server, token_params)
      assert response.token_type == "Bearer"
      assert response.scope == "mcp"
      assert is_binary(response.access_token)
      assert is_binary(response.refresh_token)
      assert response.expires_in == Server.access_token_lifetime()

      # access token verifies under the audience
      assert {:ok, claims} = Jwt.verify(Server, response.access_token)

      assert claims["sub"] == user.id
      assert claims["client_id"] == client.id
      assert claims["scope"] == "mcp"
    end

    test "rejects re-using an already-consumed code", %{user: user} do
      {client, _} = register_client()
      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      params = %{
        "grant_type" => "authorization_code",
        "code" => Authorize.get_raw_code(code),
        "redirect_uri" => "https://chat.example.com/cb",
        "code_verifier" => verifier,
        "client_id" => client.id,
        "resource" => Server.resource_url()
      }

      assert {:ok, _} = Token.exchange_authorization_code(Server, params)
      assert {:error, :reuse} = Token.exchange_authorization_code(Server, params)
    end

    test "rejects bad PKCE verifier", %{user: user} do
      {client, _} = register_client()
      {_real_verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      assert {:error, :pkce} =
               Token.exchange_authorization_code(Server, %{
                 "grant_type" => "authorization_code",
                 "code" => Authorize.get_raw_code(code),
                 "redirect_uri" => "https://chat.example.com/cb",
                 "code_verifier" => "wrong",
                 "client_id" => client.id,
                 "resource" => Server.resource_url()
               })
    end

    test "rejects mismatched redirect_uri at token time", %{user: user} do
      {client, _} = register_client()
      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      assert {:error, :redirect_mismatch} =
               Token.exchange_authorization_code(Server, %{
                 "grant_type" => "authorization_code",
                 "code" => Authorize.get_raw_code(code),
                 "redirect_uri" => "https://other.example.com/cb",
                 "code_verifier" => verifier,
                 "client_id" => client.id,
                 "resource" => Server.resource_url()
               })
    end

    test "rejects an equivalent-but-not-identical redirect_uri at token time (RFC 9700 §4.1)", %{
      user: user
    } do
      {client, _} = register_client("https://chat.example.com/cb")
      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      # Same URI with different surface form (case + default port +
      # trailing slash) — RFC 9700 requires byte-exact match.
      assert {:error, :redirect_mismatch} =
               Token.exchange_authorization_code(Server, %{
                 "grant_type" => "authorization_code",
                 "code" => Authorize.get_raw_code(code),
                 "redirect_uri" => "HTTPS://CHAT.EXAMPLE.COM:443/cb/",
                 "code_verifier" => verifier,
                 "client_id" => client.id,
                 "resource" => Server.resource_url()
               })
    end

    test "rejects an unacceptable resource at token time with :invalid_target (RFC 8707 §2)",
         %{user: user} do
      {client, _} = register_client()
      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      assert {:error, :invalid_target} =
               Token.exchange_authorization_code(Server, %{
                 "grant_type" => "authorization_code",
                 "code" => Authorize.get_raw_code(code),
                 "redirect_uri" => "https://chat.example.com/cb",
                 "code_verifier" => verifier,
                 "client_id" => client.id,
                 "resource" => "https://other.example.com/api"
               })
    end

    test "a missing code_verifier is invalid_request and leaves the code usable (OAuth 2.1 §3.2.4)",
         %{user: user} do
      {client, _} = register_client()
      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      params = %{
        "grant_type" => "authorization_code",
        "code" => Authorize.get_raw_code(code),
        "redirect_uri" => "https://chat.example.com/cb",
        "client_id" => client.id
      }

      assert {:error, :invalid_request} = Token.exchange_authorization_code(Server, params)

      assert {:error, :invalid_request} =
               Token.exchange_authorization_code(Server, Map.put(params, "code_verifier", ""))

      assert {:ok, _} =
               Token.exchange_authorization_code(
                 Server,
                 Map.put(params, "code_verifier", verifier)
               )
    end

    test "accepts a token request without redirect_uri (OAuth 2.1 §4.1.3)", %{user: user} do
      {client, _} = register_client()
      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      assert {:ok, _} =
               Token.exchange_authorization_code(Server, %{
                 "grant_type" => "authorization_code",
                 "code" => Authorize.get_raw_code(code),
                 "code_verifier" => verifier,
                 "client_id" => client.id
               })
    end

    test "an unknown client is invalid_client (OAuth 2.1 §3.2.4)" do
      assert {:error, :invalid_client} =
               Token.exchange_authorization_code(Server, %{
                 "grant_type" => "authorization_code",
                 "code" => "code",
                 "code_verifier" => "verifier",
                 "client_id" => "unknown-client"
               })

      assert {:error, :invalid_client} =
               Token.exchange_refresh_token(Server, %{
                 "grant_type" => "refresh_token",
                 "refresh_token" => "token",
                 "client_id" => "unknown-client"
               })
    end

    test "a failed exchange leaves the code usable, and grant errors come before target errors",
         %{user: user} do
      {client, _} = register_client()
      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      params = %{
        "grant_type" => "authorization_code",
        "code" => Authorize.get_raw_code(code),
        "code_verifier" => verifier,
        "client_id" => client.id
      }

      assert {:error, :pkce} =
               Token.exchange_authorization_code(Server, %{params | "code_verifier" => "wrong"})

      assert {:error, :redirect_mismatch} =
               Token.exchange_authorization_code(
                 Server,
                 Map.merge(params, %{
                   "redirect_uri" => "https://other.example.com/cb",
                   "resource" => "https://other.example.com/api"
                 })
               )

      assert {:error, :invalid_target} =
               Token.exchange_authorization_code(
                 Server,
                 Map.put(params, "resource", "https://other.example.com/api")
               )

      assert {:ok, _} = Token.exchange_authorization_code(Server, params)
      assert {:error, :reuse} = Token.exchange_authorization_code(Server, params)
    end
  end

  describe "chain_id claim" do
    @bypass [context: %{private: %{ash_authentication?: true}}]

    defp grant_for(client, user) do
      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      Token.exchange_authorization_code(Server, %{
        "grant_type" => "authorization_code",
        "code" => code.id,
        "redirect_uri" => "https://chat.example.com/cb",
        "code_verifier" => verifier,
        "client_id" => client.id,
        "resource" => Server.resource_url()
      })
    end

    defp refresh_with(client, refresh_token) do
      Token.exchange_refresh_token(Server, %{
        "grant_type" => "refresh_token",
        "refresh_token" => refresh_token,
        "client_id" => client.id,
        "resource" => Server.resource_url()
      })
    end

    defp chain_id_of(access_token) do
      {:ok, claims} = Jwt.verify(Server, access_token)
      claims["chain_id"]
    end

    # The check the `Oauth2Server` moduledoc gives a resource server.
    defp chain_live?(chain_id) do
      OAuthRefreshToken
      |> Ash.Query.filter(chain_id == ^chain_id and is_nil(revoked_at))
      |> Ash.exists?(@bypass)
    end

    test "names the refresh chain, and survives rotation", %{user: user} do
      {client, _} = register_client()

      assert {:ok, first} = grant_for(client, user)
      assert [root] = Ash.read!(OAuthRefreshToken, @bypass)
      assert chain_id_of(first.access_token) == root.chain_id
      assert root.id == root.chain_id

      assert {:ok, second} = refresh_with(client, first.refresh_token)
      assert chain_id_of(second.access_token) == root.chain_id
    end

    test "each grant starts its own chain", %{user: user} do
      {client, _} = register_client()

      assert {:ok, one} = grant_for(client, user)
      assert {:ok, two} = grant_for(client, user)
      assert chain_id_of(one.access_token) != chain_id_of(two.access_token)
    end

    test "is absent for a client without the refresh_token grant", %{user: user} do
      {:ok, client, _} =
        Register.register(Server, %{
          "client_name" => "No Refresh",
          "redirect_uris" => ["https://chat.example.com/cb"],
          "grant_types" => ["authorization_code"]
        })

      assert {:ok, response} = grant_for(client, user)
      assert is_nil(response.refresh_token)
      assert is_nil(chain_id_of(response.access_token))
    end

    test "lets a resource server see a chain revoked at the revocation endpoint",
         %{user: user} do
      {client, _} = register_client()
      {:ok, one} = grant_for(client, user)
      {:ok, two} = grant_for(client, user)

      assert chain_live?(chain_id_of(one.access_token))

      assert :ok =
               Token.revoke(Server, %{"token" => one.refresh_token, "client_id" => client.id})

      refute chain_live?(chain_id_of(one.access_token))
      # Another grant of the same user and client is unaffected.
      assert chain_live?(chain_id_of(two.access_token))
    end

    test "lets a resource server see a chain revoked by reuse detection", %{user: user} do
      {client, _} = register_client()
      {:ok, first} = grant_for(client, user)
      {:ok, second} = refresh_with(client, first.refresh_token)

      assert chain_live?(chain_id_of(second.access_token))
      assert {:error, :reuse} = refresh_with(client, first.refresh_token)
      refute chain_live?(chain_id_of(second.access_token))
    end
  end

  describe "refresh_token grant" do
    test "rotates: old refresh stops working, new one works once", %{user: user} do
      {client, _} = register_client()
      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      {:ok, first} =
        Token.exchange_authorization_code(Server, %{
          "grant_type" => "authorization_code",
          "code" => Authorize.get_raw_code(code),
          "redirect_uri" => "https://chat.example.com/cb",
          "code_verifier" => verifier,
          "client_id" => client.id,
          "resource" => Server.resource_url()
        })

      refresh_params = fn rt ->
        %{
          "grant_type" => "refresh_token",
          "refresh_token" => rt,
          "client_id" => client.id,
          "resource" => Server.resource_url()
        }
      end

      assert {:ok, second} =
               Token.exchange_refresh_token(Server, refresh_params.(first.refresh_token))

      assert second.refresh_token != first.refresh_token

      # Reuse of the original refresh token after rotation is detected and
      # revokes the chain.
      assert {:error, :reuse} =
               Token.exchange_refresh_token(Server, refresh_params.(first.refresh_token))

      # The new refresh token is now also revoked because of chain revocation.
      assert {:error, :revoked} =
               Token.exchange_refresh_token(Server, refresh_params.(second.refresh_token))
    end

    test "chain revocation revokes every rotation descendant in one shot",
         %{user: user} do
      {client, _} = register_client()
      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      {:ok, first} =
        Token.exchange_authorization_code(Server, %{
          "grant_type" => "authorization_code",
          "code" => Authorize.get_raw_code(code),
          "redirect_uri" => "https://chat.example.com/cb",
          "code_verifier" => verifier,
          "client_id" => client.id,
          "resource" => Server.resource_url()
        })

      refresh_params = fn rt ->
        %{
          "grant_type" => "refresh_token",
          "refresh_token" => rt,
          "client_id" => client.id,
          "resource" => Server.resource_url()
        }
      end

      # Rotate the chain three times — four rows total in the chain.
      {:ok, second} =
        Token.exchange_refresh_token(Server, refresh_params.(first.refresh_token))

      {:ok, third} =
        Token.exchange_refresh_token(Server, refresh_params.(second.refresh_token))

      {:ok, _fourth} =
        Token.exchange_refresh_token(Server, refresh_params.(third.refresh_token))

      rows_before =
        Oauth2ServerTest.OAuthRefreshToken
        |> Ash.read!(context: %{private: %{ash_authentication?: true}})

      assert length(rows_before) == 4

      # Every row carries the same chain_id (set on initial issuance,
      # inherited through every rotation).
      assert [chain_id] = rows_before |> Enum.map(& &1.chain_id) |> Enum.uniq()
      refute is_nil(chain_id)

      # Generation increments by 1 with every rotation, starting at 0.
      generations = rows_before |> Enum.map(& &1.generation) |> Enum.sort()
      assert generations == [0, 1, 2, 3]

      # Trigger chain revocation by reusing the original refresh token.
      assert {:error, :reuse} =
               Token.exchange_refresh_token(Server, refresh_params.(first.refresh_token))

      rows_after =
        Oauth2ServerTest.OAuthRefreshToken
        |> Ash.read!(context: %{private: %{ash_authentication?: true}})

      assert length(rows_after) == 4
      assert Enum.all?(rows_after, &(not is_nil(&1.revoked_at)))
    end

    test "rejects an unacceptable resource with :invalid_target and keeps the grant usable",
         %{user: user} do
      {client, _} = register_client()
      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      {:ok, first} =
        Token.exchange_authorization_code(Server, %{
          "grant_type" => "authorization_code",
          "code" => Authorize.get_raw_code(code),
          "redirect_uri" => "https://chat.example.com/cb",
          "code_verifier" => verifier,
          "client_id" => client.id,
          "resource" => Server.resource_url()
        })

      refresh_params = %{
        "grant_type" => "refresh_token",
        "refresh_token" => first.refresh_token,
        "client_id" => client.id
      }

      assert {:error, :invalid_target} =
               Token.exchange_refresh_token(
                 Server,
                 Map.put(refresh_params, "resource", "https://other.example.com/api")
               )

      assert {:ok, _} =
               Token.exchange_refresh_token(
                 Server,
                 Map.put(refresh_params, "resource", Server.resource_url())
               )
    end

    test "an empty refresh_token is invalid_request (OAuth 2.1 §3.2)" do
      {client, _} = register_client()

      assert {:error, :invalid_request} =
               Token.exchange_refresh_token(Server, %{
                 "grant_type" => "refresh_token",
                 "refresh_token" => "",
                 "client_id" => client.id
               })
    end

    test "a replayed refresh token is detected even with a wrong resource (OAuth 2.1 §4.3.1)",
         %{user: user} do
      {client, _} = register_client()
      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      {:ok, first} =
        Token.exchange_authorization_code(Server, %{
          "grant_type" => "authorization_code",
          "code" => Authorize.get_raw_code(code),
          "code_verifier" => verifier,
          "client_id" => client.id
        })

      refresh_params = fn rt, resource ->
        %{
          "grant_type" => "refresh_token",
          "refresh_token" => rt,
          "client_id" => client.id,
          "resource" => resource
        }
      end

      {:ok, second} =
        Token.exchange_refresh_token(Server, refresh_params.(first.refresh_token, nil))

      assert {:error, :reuse} =
               Token.exchange_refresh_token(
                 Server,
                 refresh_params.(first.refresh_token, "https://other.example.com/api")
               )

      assert {:error, :revoked} =
               Token.exchange_refresh_token(Server, refresh_params.(second.refresh_token, nil))
    end

    test "scope on refresh narrows the access token and rejects a wider scope (OAuth 2.1 §4.3.1)",
         %{user: user} do
      server = Oauth2ServerTest.DynamicScopesServer

      {:ok, client, _} =
        Register.register(server, %{
          "client_name" => "Test",
          "redirect_uris" => ["https://chat.example.com/cb"],
          "grant_types" => ["authorization_code", "refresh_token"]
        })

      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          server,
          client
          |> authorize_params(challenge, "https://chat.example.com/cb")
          |> Map.merge(%{"scope" => "mcp dynamic.scope", "resource" => server.resource_url()})
        )

      code = Authorize.issue_code!(server, user, validated)

      {:ok, first} =
        Token.exchange_authorization_code(server, %{
          "grant_type" => "authorization_code",
          "code" => Authorize.get_raw_code(code),
          "code_verifier" => verifier,
          "client_id" => client.id
        })

      refresh = fn rt, scope ->
        Token.exchange_refresh_token(server, %{
          "grant_type" => "refresh_token",
          "refresh_token" => rt,
          "client_id" => client.id,
          "scope" => scope
        })
      end

      assert {:error, :invalid_scope} = refresh.(first.refresh_token, "mcp other")

      assert {:ok, narrowed} = refresh.(first.refresh_token, "mcp")
      assert narrowed.scope == "mcp"
      assert {:ok, %{"scope" => "mcp"}} = Jwt.verify(server, narrowed.access_token)

      # The new refresh token keeps the scope of the grant.
      assert {:ok, full} = refresh.(narrowed.refresh_token, nil)
      assert full.scope == "mcp dynamic.scope"

      # A replay is reuse, even when it also asks for a wider scope.
      assert {:error, :reuse} = refresh.(first.refresh_token, "mcp other")

      # A scope that is not a string is a malformed request.
      for scope <- [%{"x" => "y"}, ["mcp"]] do
        assert {:error, :invalid_request} = refresh.(full.refresh_token, scope)
      end
    end

    test "a client without the refresh_token grant gets no refresh token (OAuth 2.1 §3.2.4)",
         %{user: user} do
      {:ok, client, body} =
        Register.register(Server, %{
          "client_name" => "Default grants",
          "redirect_uris" => ["https://chat.example.com/cb"]
        })

      assert body["grant_types"] == ["authorization_code"]

      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      assert {:ok, %{refresh_token: nil, access_token: access_token}} =
               Token.exchange_authorization_code(Server, %{
                 "grant_type" => "authorization_code",
                 "code" => Authorize.get_raw_code(code),
                 "code_verifier" => verifier,
                 "client_id" => client.id
               })

      assert is_binary(access_token)

      assert {:error, :unauthorized_client} =
               Token.exchange_refresh_token(Server, %{
                 "grant_type" => "refresh_token",
                 "refresh_token" => "any",
                 "client_id" => client.id
               })
    end
  end

  describe "revocation notifications" do
    setup do
      Process.register(self(), :revocation_probe)
      :ok
    end

    defp start_chain(client, user) do
      {verifier, challenge} = pkce_pair()

      {:ok, validated} =
        Authorize.validate_request(
          Server,
          authorize_params(client, challenge, "https://chat.example.com/cb")
        )

      code = Authorize.issue_code!(Server, user, validated)

      Token.exchange_authorization_code(Server, %{
        "grant_type" => "authorization_code",
        "code" => code.id,
        "redirect_uri" => "https://chat.example.com/cb",
        "code_verifier" => verifier,
        "client_id" => client.id,
        "resource" => Server.resource_url()
      })
    end

    defp rotate(client, refresh_token) do
      Token.exchange_refresh_token(Server, %{
        "grant_type" => "refresh_token",
        "refresh_token" => refresh_token,
        "client_id" => client.id,
        "resource" => Server.resource_url()
      })
    end

    defp revocations do
      receive do
        {:notified, %{action: %{name: :revoke}} = notification} ->
          [notification | revocations()]

        {:notified, _other} ->
          revocations()
      after
        0 -> []
      end
    end

    defp reason(notification),
      do: notification.changeset.context[:oauth2_server][:revocation_reason]

    test "the revocation endpoint notifies once per revoked row, with its reason",
         %{user: user} do
      {client, _} = register_client()
      {:ok, first} = start_chain(client, user)
      {:ok, second} = rotate(client, first.refresh_token)
      _ = revocations()

      assert :ok =
               Token.revoke(Server, %{"token" => second.refresh_token, "client_id" => client.id})

      notifications = revocations()
      assert length(notifications) == 2
      assert Enum.all?(notifications, &(reason(&1) == :revoke_endpoint))

      assert [{user_id, client_id}] =
               notifications |> Enum.map(&{&1.data.user_id, &1.data.client_id}) |> Enum.uniq()

      assert user_id == user.id
      assert client_id == client.id
      assert [_chain_id] = notifications |> Enum.map(& &1.data.chain_id) |> Enum.uniq()
      assert Enum.all?(notifications, &(not is_nil(&1.data.revoked_at)))
    end

    test "reuse detection notifies with its reason", %{user: user} do
      {client, _} = register_client()
      {:ok, first} = start_chain(client, user)
      {:ok, _second} = rotate(client, first.refresh_token)
      _ = revocations()

      assert {:error, :reuse} = rotate(client, first.refresh_token)

      notifications = revocations()
      assert length(notifications) == 2
      assert Enum.all?(notifications, &(reason(&1) == :reuse_detected))
    end

    test "revoking an already revoked chain notifies nothing", %{user: user} do
      {client, _} = register_client()
      {:ok, first} = start_chain(client, user)
      params = %{"token" => first.refresh_token, "client_id" => client.id}

      assert :ok = Token.revoke(Server, params)
      assert [_] = revocations()

      assert :ok = Token.revoke(Server, params)
      assert [] = revocations()
    end

    test "a notifier that needs previous values still gets the chain revoked",
         %{user: user} do
      Process.put(:revocation_needs_original_data?, true)
      {client, _} = register_client()
      {:ok, first} = start_chain(client, user)
      {:ok, second} = rotate(client, first.refresh_token)
      _ = revocations()

      assert :ok =
               Token.revoke(Server, %{"token" => second.refresh_token, "client_id" => client.id})

      assert [_, _] = revocations()
      assert {:error, :revoked} = rotate(client, second.refresh_token)
    end
  end
end
