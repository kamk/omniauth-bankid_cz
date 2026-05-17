# frozen_string_literal: true

require "base64"
require "digest"
require "json"
require "jwt"
require "net/http"
require "omniauth"
require "openssl"
require "securerandom"
require "uri"

require_relative "bankid_cz/version"

module OmniAuth
  module Strategies
    class BankidCz
      include OmniAuth::Strategy

      SANDBOX_SITE = "https://oidc.sandbox.bankid.cz"
      PRODUCTION_SITE = "https://oidc.bankid.cz"
      CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

      SESSION_STATE_KEY = "omniauth.bankid_cz.state"
      SESSION_NONCE_KEY = "omniauth.bankid_cz.nonce"
      SESSION_CODE_VERIFIER_KEY = "omniauth.bankid_cz.code_verifier"
      SESSION_REDIRECT_URI_KEY = "omniauth.bankid_cz.redirect_uri"

      class Error < StandardError; end
      class ConfigurationError < Error; end
      class CallbackError < Error; end
      class TokenError < Error; end
      class IdTokenError < Error; end

      option :name, "bankid_cz"
      option :client_id, nil
      option :client_secret, nil
      option :scope, "openid"
      option :authorize_params, {}
      option :site, nil
      option :issuer, nil
      option :authorize_path, "/auth"
      option :token_path, "/token"
      option :logout_path, "/logout"
      option :jwks_path, "/.well-known/jwks"
      option :jwks_uri, nil
      option :jwks_cache_ttl, 3600
      option :id_token_signing_algorithms, ["ES512", "PS512"]
      option :client_assertion_algorithm, "HS256"
      option :client_assertion_expiry, 300
      option :client_assertion_issuer, nil
      option :pkce_verifier_bytes, 64
      option :token_leeway, 60
      option :http_client, nil

      attr_reader :access_token, :refresh_token, :expires_at, :id_token, :id_token_claims, :token_type

      uid { id_token_claims.fetch("sub") }

      info do
        {
          "name" => id_token_claims["name"],
          "email" => id_token_claims["email"],
          "first_name" => id_token_claims["given_name"],
          "last_name" => id_token_claims["family_name"]
        }.compact
      end

      credentials do
        {
          "token" => access_token,
          "refresh_token" => refresh_token,
          "expires" => !!expires_at,
          "expires_at" => expires_at,
          "token_type" => token_type,
          "id_token" => id_token
        }.compact
      end

      extra do
        {
          "raw_info" => id_token_claims,
          "state" => @auth_state
        }
      end

      class << self
        def site_for_environment(env = ENV)
          environment = env["RAILS_ENV"] || env["APP_ENV"] || "development"
          environment == "production" ? PRODUCTION_SITE : SANDBOX_SITE
        end

        def logout_url(params = {})
          site = normalize_site(params.delete(:site) || site_for_environment)
          uri = URI.join("#{site}/", logout_path(params.delete(:logout_path)))
          query = optional_logout_params(params)
          uri.query = URI.encode_www_form(query) unless query.empty?
          uri.to_s
        end

        def jwks_cache
          @jwks_cache ||= {}
        end

        def clear_jwks_cache!
          jwks_cache.clear
        end

        private

        def logout_path(path)
          path || "/logout"
        end

        def optional_logout_params(params)
          {
            "id_token_hint" => params[:id_token_hint],
            "post_logout_redirect_uri" => params[:post_logout_redirect_uri],
            "state" => params[:state]
          }.merge(stringify_keys(params.fetch(:params, {}))).compact
        end

        def stringify_keys(hash)
          hash.each_with_object({}) { |(key, value), result| result[key.to_s] = value }
        end

        def normalize_site(site)
          site.to_s.sub(%r{/+\z}, "")
        end
      end

      def request_phase
        validate_required_options!

        state = secure_token
        nonce = secure_token
        code_verifier = secure_code_verifier
        redirect_uri = redirect_uri_for_provider

        session[SESSION_STATE_KEY] = state
        session[SESSION_NONCE_KEY] = nonce
        session[SESSION_CODE_VERIFIER_KEY] = code_verifier
        session[SESSION_REDIRECT_URI_KEY] = redirect_uri

        redirect authorization_url(
          state: state,
          nonce: nonce,
          code_challenge: code_challenge(code_verifier),
          redirect_uri: redirect_uri
        )
      end

      def callback_phase
        validate_required_options!
        raise_callback_error!(request.params["error"], request.params["error_description"]) if request.params["error"]

        @auth_state = validate_state!
        code = request.params["code"]
        raise CallbackError, "Missing authorization code" if empty?(code)

        token_response = exchange_code_for_token(code)
        assign_token_response(token_response)
        @id_token_claims = validate_id_token(@id_token)
        validate_nonce!

        super
      rescue Error => e
        fail!(:invalid_credentials, e)
      ensure
        clear_callback_session!
      end

      def logout_url(params = {})
        self.class.logout_url(params.merge(site: site, logout_path: options.logout_path))
      end

      def site
        normalize_site(options.site || self.class.site_for_environment)
      end

      def issuer
        options.issuer || "#{site}/"
      end

      private

      def authorization_url(state:, nonce:, code_challenge:, redirect_uri:)
        uri = endpoint_uri(options.authorize_path)
        uri.query = URI.encode_www_form(
          authorization_params(
            state: state,
            nonce: nonce,
            code_challenge: code_challenge,
            redirect_uri: redirect_uri
          )
        )
        uri.to_s
      end

      def authorization_params(state:, nonce:, code_challenge:, redirect_uri:)
        {
          "client_id" => options.client_id,
          "redirect_uri" => redirect_uri,
          "response_type" => "code",
          "scope" => options.scope,
          "state" => state,
          "nonce" => nonce,
          "code_challenge" => code_challenge,
          "code_challenge_method" => "S256"
        }.merge(resolve_option_hash(options.authorize_params))
      end

      def exchange_code_for_token(code)
        response = http_post_form(
          token_endpoint,
          token_request_params(
            code: code,
            redirect_uri: session[SESSION_REDIRECT_URI_KEY] || redirect_uri_for_provider,
            code_verifier: session[SESSION_CODE_VERIFIER_KEY]
          )
        )

        parse_token_response(response)
      end

      def token_request_params(code:, redirect_uri:, code_verifier:)
        {
          "grant_type" => "authorization_code",
          "code" => code,
          "redirect_uri" => redirect_uri,
          "client_id" => options.client_id,
          "code_verifier" => code_verifier,
          "client_assertion_type" => CLIENT_ASSERTION_TYPE,
          "client_assertion" => client_assertion
        }
      end

      def client_assertion
        now = Time.now.to_i
        payload = {
          "iss" => options.client_assertion_issuer || options.client_id,
          "sub" => options.client_id,
          "aud" => token_endpoint.to_s,
          "jti" => SecureRandom.uuid,
          "iat" => now,
          "exp" => now + options.client_assertion_expiry.to_i
        }

        JWT.encode(payload, options.client_secret, options.client_assertion_algorithm)
      end

      def parse_token_response(response)
        body = parse_json(response.body)
        return body if response.code.to_i == 200

        error = body["error_description"] || body["error"] || "Token endpoint returned HTTP #{response.code}"
        raise TokenError, error
      end

      def assign_token_response(token_response)
        @access_token = token_response["access_token"]
        @refresh_token = token_response["refresh_token"]
        @token_type = token_response["token_type"]
        @id_token = token_response["id_token"]
        @expires_at = Time.now.to_i + token_response["expires_in"].to_i if token_response["expires_in"]

        raise TokenError, "Token response is missing id_token" if empty?(@id_token)
      end

      def validate_id_token(token)
        header = decode_unverified_header(token)
        algorithm = header.fetch("alg")
        allowed_algorithms = Array(options.id_token_signing_algorithms).map(&:to_s)
        raise IdTokenError, "Unexpected id_token signing algorithm #{algorithm}" unless allowed_algorithms.include?(algorithm)

        key = algorithm.start_with?("HS") ? options.client_secret : nil
        decode_options = {
          algorithms: allowed_algorithms,
          verify_iss: true,
          iss: issuer,
          verify_aud: true,
          aud: options.client_id,
          verify_iat: true,
          leeway: options.token_leeway.to_i
        }
        decode_options[:jwks] = method(:jwks) unless key

        payload, = JWT.decode(token, key, true, decode_options)
        raise IdTokenError, "id_token is missing sub" if empty?(payload["sub"])

        payload
      rescue JWT::DecodeError, JWT::VerificationError, KeyError => e
        raise IdTokenError, e.message
      end

      def validate_nonce!
        expected_nonce = session[SESSION_NONCE_KEY]
        actual_nonce = id_token_claims["nonce"]
        raise IdTokenError, "Invalid nonce" unless secure_compare(expected_nonce, actual_nonce)
      end

      def validate_state!
        expected_state = session[SESSION_STATE_KEY]
        actual_state = request.params["state"]
        raise CallbackError, "Invalid state" unless secure_compare(expected_state, actual_state)

        actual_state
      end

      def raise_callback_error!(error, description)
        message = [error, description].compact.join(": ")
        raise CallbackError, message
      end

      def jwks(_options = nil)
        uri = jwks_uri.to_s
        cached = self.class.jwks_cache[uri]
        now = Time.now.to_i
        return cached[:keys] if cached && cached[:expires_at] > now

        keys = fetch_jwks
        self.class.jwks_cache[uri] = {
          keys: keys,
          expires_at: now + options.jwks_cache_ttl.to_i
        }
        keys
      end

      def fetch_jwks
        response = http_get(jwks_uri)
        body = parse_json(response.body)
        raise IdTokenError, "JWKS endpoint returned HTTP #{response.code}" unless response.code.to_i == 200
        raise IdTokenError, "JWKS response is missing keys" unless body["keys"].is_a?(Array)

        body
      end

      def jwks_uri
        URI(options.jwks_uri || endpoint_uri(options.jwks_path))
      end

      def http_post_form(uri, params)
        request = Net::HTTP::Post.new(uri)
        request["Accept"] = "application/json"
        request.set_form_data(params)
        perform_http_request(uri, request)
      end

      def http_get(uri)
        request = Net::HTTP::Get.new(uri)
        request["Accept"] = "application/json"
        perform_http_request(uri, request)
      end

      def perform_http_request(uri, request)
        return options.http_client.call(uri, request) if options.http_client.respond_to?(:call)

        Net::HTTP.start(uri.hostname, uri.port, use_ssl: uri.scheme == "https") do |http|
          http.request(request)
        end
      end

      def parse_json(body)
        JSON.parse(body.to_s)
      rescue JSON::ParserError => e
        raise TokenError, "Invalid JSON response: #{e.message}"
      end

      def endpoint_uri(path)
        URI.join("#{site}/", path.to_s.sub(%r{\A/+}, ""))
      end

      def token_endpoint
        endpoint_uri(options.token_path)
      end

      def redirect_uri_for_provider
        full_host + callback_path
      end

      def secure_token
        SecureRandom.urlsafe_base64(32)
      end

      def secure_code_verifier
        SecureRandom.urlsafe_base64(options.pkce_verifier_bytes.to_i)
      end

      def code_challenge(code_verifier)
        Base64.urlsafe_encode64(Digest::SHA256.digest(code_verifier), padding: false)
      end

      def decode_unverified_header(token)
        _payload, header = JWT.decode(token, nil, false)
        header
      rescue JWT::DecodeError => e
        raise IdTokenError, e.message
      end

      def secure_compare(expected, actual)
        return false if empty?(expected) || empty?(actual)

        expected = expected.to_s
        actual = actual.to_s
        return false unless expected.bytesize == actual.bytesize

        Rack::Utils.secure_compare(expected, actual)
      end

      def validate_required_options!
        raise ConfigurationError, "Missing client_id" if empty?(options.client_id)
        raise ConfigurationError, "Missing client_secret" if empty?(options.client_secret)
      end

      def resolve_option_hash(value)
        value = value.call(env) if value.respond_to?(:call)
        stringify_keys(value || {})
      end

      def stringify_keys(hash)
        hash.each_with_object({}) { |(key, value), result| result[key.to_s] = value }
      end

      def normalize_site(value)
        value.to_s.sub(%r{/+\z}, "")
      end

      def empty?(value)
        value.nil? || value.to_s.empty?
      end

      def clear_callback_session!
        session.delete(SESSION_STATE_KEY)
        session.delete(SESSION_NONCE_KEY)
        session.delete(SESSION_CODE_VERIFIER_KEY)
        session.delete(SESSION_REDIRECT_URI_KEY)
      end
    end
  end
end
