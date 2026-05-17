# frozen_string_literal: true

require "test_helper"

class OmniAuth::TestBankidCz < Minitest::Test
  CLIENT_ID = "client-123"
  CLIENT_SECRET = "shared-secret"
  ISSUER = "https://issuer.example/"
  SITE = "https://issuer.example"

  def setup
    @old_request_validation_phase = OmniAuth.config.request_validation_phase
    @old_silence_get_warning = OmniAuth.config.silence_get_warning
    OmniAuth.config.request_validation_phase = nil
    OmniAuth.config.silence_get_warning = true
    OmniAuth::Strategies::BankidCz.clear_jwks_cache!
  end

  def teardown
    OmniAuth.config.request_validation_phase = @old_request_validation_phase
    OmniAuth.config.silence_get_warning = @old_silence_get_warning
    OmniAuth::Strategies::BankidCz.clear_jwks_cache!
  end

  def test_that_it_has_a_version_number
    assert_equal "1.0.0", OmniAuth::BankidCz::VERSION
    assert_equal OmniAuth::BankidCz::VERSION, Omniauth::BankidCz::VERSION
  end

  def test_strategy_uses_bankid_cz_provider_name
    assert_equal "bankid_cz", build_strategy.options.name
  end

  def test_site_selection_uses_production_only_for_production_environment
    with_env("RAILS_ENV" => "production", "APP_ENV" => "development") do
      assert_equal "https://oidc.bankid.cz", OmniAuth::Strategies::BankidCz.site_for_environment
    end

    with_env("RAILS_ENV" => nil, "APP_ENV" => "production") do
      assert_equal "https://oidc.bankid.cz", OmniAuth::Strategies::BankidCz.site_for_environment
    end

    with_env("RAILS_ENV" => "test", "APP_ENV" => "production") do
      assert_equal "https://oidc.sandbox.bankid.cz", OmniAuth::Strategies::BankidCz.site_for_environment
    end
  end

  def test_request_phase_redirects_to_authorization_endpoint_with_pkce_state_and_nonce
    session = {}
    response = build_strategy.call(rack_env("/auth/bankid_cz", session: session, method: "POST"))

    assert_equal 302, response[0]
    location = response[1]["location"]
    uri = URI(location)
    params = Rack::Utils.parse_nested_query(uri.query)

    assert_equal SITE, "#{uri.scheme}://#{uri.host}"
    assert_equal "/auth", uri.path
    assert_equal CLIENT_ID, params["client_id"]
    assert_equal "http://example.org/auth/bankid_cz/callback", params["redirect_uri"]
    assert_equal "code", params["response_type"]
    assert_equal "openid", params["scope"]
    assert_equal "S256", params["code_challenge_method"]
    assert_equal session[OmniAuth::Strategies::BankidCz::SESSION_STATE_KEY], params["state"]
    assert_equal session[OmniAuth::Strategies::BankidCz::SESSION_NONCE_KEY], params["nonce"]

    verifier = session[OmniAuth::Strategies::BankidCz::SESSION_CODE_VERIFIER_KEY]
    expected_challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(verifier), padding: false)
    assert_equal expected_challenge, params["code_challenge"]
    assert_operator verifier.bytesize, :>=, 43
    assert_operator verifier.bytesize, :<=, 128
  end

  def test_callback_exchanges_code_with_client_secret_jwt_and_builds_auth_hash
    rsa_key = OpenSSL::PKey::RSA.generate(2048)
    jwks = { "keys" => [JWT::JWK.new(rsa_key.public_key, "kid-1").export] }
    token_requests = []
    nonce = "nonce-value"
    id_token = signed_id_token(rsa_key, nonce: nonce, kid: "kid-1")
    http_client = lambda do |uri, request|
      case [request.method, uri.path]
      when ["POST", "/token"]
        token_requests << Rack::Utils.parse_nested_query(request.body)
        FakeResponse.new(200, JSON.generate(
          "access_token" => "access-token",
          "refresh_token" => "refresh-token",
          "token_type" => "Bearer",
          "expires_in" => 3600,
          "id_token" => id_token
        ))
      when ["GET", "/.well-known/jwks"]
        FakeResponse.new(200, JSON.generate(jwks))
      else
        flunk "Unexpected HTTP call to #{request.method} #{uri}"
      end
    end
    captured_auth = nil
    app = lambda do |env|
      captured_auth = env["omniauth.auth"]
      [200, {}, ["OK"]]
    end
    session = callback_session(state: "state-value", nonce: nonce, code_verifier: "verifier-value")
    response = build_strategy(app: app, http_client: http_client).call(
      rack_env("/auth/bankid_cz/callback?code=auth-code&state=state-value", session: session)
    )

    assert_equal 200, response[0]
    assert_equal "bankid_cz", captured_auth.provider
    assert_equal "subject-123", captured_auth.uid
    assert_equal "access-token", captured_auth.credentials.token
    assert_equal "refresh-token", captured_auth.credentials.refresh_token
    assert_equal "Bearer", captured_auth.credentials.token_type
    assert_equal id_token, captured_auth.credentials.id_token
    assert_equal "Jan Novak", captured_auth.info.name
    assert_equal "subject-123", captured_auth.extra.raw_info.sub
    assert_equal "state-value", captured_auth.extra.state
    assert_empty session

    token_request = token_requests.fetch(0)
    assert_equal "authorization_code", token_request["grant_type"]
    assert_equal "auth-code", token_request["code"]
    assert_equal "http://example.org/auth/bankid_cz/callback", token_request["redirect_uri"]
    assert_equal CLIENT_ID, token_request["client_id"]
    assert_equal "verifier-value", token_request["code_verifier"]
    assert_equal OmniAuth::Strategies::BankidCz::CLIENT_ASSERTION_TYPE, token_request["client_assertion_type"]

    assertion_payload, = JWT.decode(token_request["client_assertion"], CLIENT_SECRET, true, algorithms: ["HS256"])
    assert_equal CLIENT_ID, assertion_payload["iss"]
    assert_equal CLIENT_ID, assertion_payload["sub"]
    assert_equal "#{SITE}/token", assertion_payload["aud"]
    assert assertion_payload["jti"]
  end

  def test_callback_rejects_invalid_state_before_calling_token_endpoint
    http_client = ->(_uri, _request) { flunk "Token endpoint should not be called" }
    session = callback_session(state: "expected-state", nonce: "nonce-value", code_verifier: "verifier-value")
    env = rack_env("/auth/bankid_cz/callback?code=auth-code&state=wrong-state", session: session)
    response = build_strategy(http_client: http_client).call(env)

    assert_equal 302, response[0]
    assert_instance_of OmniAuth::Strategies::BankidCz::CallbackError, env["omniauth.error"]
    assert_equal :invalid_credentials, env["omniauth.error.type"]
    assert_empty session
  end

  def test_callback_rejects_invalid_nonce
    rsa_key = OpenSSL::PKey::RSA.generate(2048)
    jwks = { "keys" => [JWT::JWK.new(rsa_key.public_key, "kid-1").export] }
    id_token = signed_id_token(rsa_key, nonce: "wrong-nonce", kid: "kid-1")
    http_client = lambda do |uri, request|
      case [request.method, uri.path]
      when ["POST", "/token"]
        FakeResponse.new(200, JSON.generate("access_token" => "token", "id_token" => id_token))
      when ["GET", "/.well-known/jwks"]
        FakeResponse.new(200, JSON.generate(jwks))
      else
        flunk "Unexpected HTTP call to #{request.method} #{uri}"
      end
    end
    session = callback_session(state: "state-value", nonce: "expected-nonce", code_verifier: "verifier-value")
    env = rack_env("/auth/bankid_cz/callback?code=auth-code&state=state-value", session: session)
    response = build_strategy(http_client: http_client).call(env)

    assert_equal 302, response[0]
    assert_instance_of OmniAuth::Strategies::BankidCz::IdTokenError, env["omniauth.error"]
    assert_equal "Invalid nonce", env["omniauth.error"].message
    assert_empty session
  end

  def test_logout_url_helper
    url = OmniAuth::Strategies::BankidCz.logout_url(
      site: SITE,
      id_token_hint: "id-token",
      post_logout_redirect_uri: "https://app.example/logout",
      state: "logout-state"
    )
    uri = URI(url)
    params = Rack::Utils.parse_nested_query(uri.query)

    assert_equal "#{SITE}/logout", "#{uri.scheme}://#{uri.host}#{uri.path}"
    assert_equal "id-token", params["id_token_hint"]
    assert_equal "https://app.example/logout", params["post_logout_redirect_uri"]
    assert_equal "logout-state", params["state"]
  end

  private

  def build_strategy(app: ->(_env) { [200, {}, ["OK"]] }, **options)
    OmniAuth::Strategies::BankidCz.new(
      app,
      {
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        site: SITE,
        issuer: ISSUER
      }.merge(options)
    )
  end

  def rack_env(path, session:, method: "GET")
    Rack::MockRequest.env_for(path, method: method, "rack.session" => session)
  end

  def callback_session(state:, nonce:, code_verifier:)
    {
      OmniAuth::Strategies::BankidCz::SESSION_STATE_KEY => state,
      OmniAuth::Strategies::BankidCz::SESSION_NONCE_KEY => nonce,
      OmniAuth::Strategies::BankidCz::SESSION_CODE_VERIFIER_KEY => code_verifier,
      OmniAuth::Strategies::BankidCz::SESSION_REDIRECT_URI_KEY => "http://example.org/auth/bankid_cz/callback"
    }
  end

  def signed_id_token(key, nonce:, kid:)
    JWT.encode(
      {
        "iss" => ISSUER,
        "aud" => CLIENT_ID,
        "sub" => "subject-123",
        "nonce" => nonce,
        "name" => "Jan Novak",
        "iat" => Time.now.to_i,
        "exp" => Time.now.to_i + 300
      },
      key,
      "PS512",
      "kid" => kid
    )
  end
end
