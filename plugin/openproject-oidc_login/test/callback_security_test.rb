# frozen_string_literal: true

# Security tests for the OIDC callback, run against the real OmniAuth and OIDC
# gems (opf/omniauth-openid-connect, openid_connect, json-jwt) with a fake IdP
# in the same process: its own RSA key, JWKS and token responses.
#
# Covers state, nonce, replayed callbacks, replayed or tampered id_tokens,
# wrong issuer / audience / authorized party (azp), expired tokens or tokens
# issued in the future, unsigned (alg none) tokens, tokens signed with another
# key, HS256 signed with the public key, and IdP errors. Each refusal must end in OmniAuth's
# failure endpoint (no login, no exception page) with a login_failed access log
# line. CSRF on the request phase is Rails' job (omniauth-rails_csrf_protection):
# scripts/e2e-security.sh tests it against the running lab.
#
# Needs the gems OpenProject bundles, so it runs where they are installed:
#   inside the lab container (CI does this, see .github/workflows/compatibility.yml):
#     docker compose cp plugin/openproject-oidc_login/test/callback_security_test.rb openproject:/tmp/
#     docker compose exec openproject bash -lc \
#       'cd /app && bundle exec ruby -Ivendor/plugins/openproject-oidc_login/lib /tmp/callback_security_test.rb'
#   or locally, with the gem versions of OpenProject's Gemfile.lock:
#     gem install omniauth:2.4.2 openid_connect:2.2.1 addressable
#     git clone https://github.com/opf/omniauth-openid-connect /tmp/opf-oidc
#     ruby -I/tmp/opf-oidc/lib -Ilib test/callback_security_test.rb
# Without the gems it skips (the plain-Ruby unit job runs every test/*_test.rb).
require "minitest/autorun"
require "logger"
require "stringio"

begin
  require "omniauth"
  require "omniauth/openid_connect"
rescue LoadError => e
  warn "callback_security_test: skipped, gems not available (#{e.message})"
  GEMS_MISSING = true
end

unless defined?(GEMS_MISSING)
  # The strategy logs through ::Rails.logger; this test runs without Rails.
  unless defined?(::Rails) && ::Rails.respond_to?(:logger) && ::Rails.logger
    module ::Rails
      class << self
        attr_accessor :logger
      end
    end
  end

  # Plain requires (the plugin's lib/ on the load path with -I), so the file also
  # runs when copied out of the plugin folder, as CI does.
  require "oidc_login_core/config"
  require "oidc_login_core/access_log"
  require "oidc_login_core/pkce"
  require "oidc_login_core/id_token_checks"
  require "oidc_login_core/strategy"

  class CallbackSecurityTest < Minitest::Test
    ISSUER = "https://idp.test/realms/lab"
    CLIENT_ID = "openproject"
    CALLBACK = "/auth/oidc_login/callback"
    ENV_VARS = {
      "OIDC_LOGIN_ENABLED" => "true",
      "OIDC_LOGIN_ISSUER" => ISSUER,
      "OIDC_LOGIN_CLIENT_ID" => CLIENT_ID,
      "OIDC_LOGIN_CLIENT_SECRET" => "secret",
      "OIDC_LOGIN_REDIRECT_URI" => "https://op.test#{CALLBACK}",
      "OIDC_LOGIN_ACCESS_LOG" => "true"
    }.freeze

    IDP_KEY = OpenSSL::PKey::RSA.generate(2048)
    OTHER_KEY = OpenSSL::PKey::RSA.generate(2048)

    # Stands in for the token endpoint response (OpenIDConnect::AccessToken).
    FakeAccessToken = Struct.new(:id_token, :access_token, :refresh_token, :expires_in, :scope) do
      def userinfo!
        ::OpenIDConnect::ResponseObject::UserInfo.new(sub: "user-1")
      end
    end

    # The plugin strategy with the network replaced by the fake IdP:
    #   * discovery document and JWKS (#config)
    #   * token endpoint (#access_token): returns TestStrategy.next_id_token
    #   * no AuthProvider record (#prepare! needs the database)
    class TestStrategy < OidcLoginCore::Strategy
      class << self
        attr_accessor :next_id_token, :token_requests
      end

      def config
        @config ||= Struct.new(:authorization_endpoint, :token_endpoint, :userinfo_endpoint, :jwks_uri,
                               :end_session_endpoint, :jwks).new(
          "#{ISSUER}/auth", "#{ISSUER}/token", "#{ISSUER}/userinfo", "#{ISSUER}/certs", nil,
          JSON::JWK::Set.new([JSON::JWK.new(IDP_KEY.public_key, kid: "lab")])
        )
      end

      private

      def prepare!
        options.client_options.redirect_uri ||= OidcLoginCore::Config.redirect_uri
      end

      def access_token
        @access_token ||= begin
          self.class.token_requests += 1
          FakeAccessToken.new(self.class.next_id_token, "at", nil, 300, "openid")
        end
      end
    end

    def setup
      @saved_env = ENV.to_h.slice(*ENV_VARS.keys)
      ENV.update(ENV_VARS)
      @log = StringIO.new
      ::Rails.logger = Logger.new(@log)
      OmniAuth.config.logger = Logger.new(StringIO.new)
      OmniAuth.config.on_failure = ->(env) { [302, { "location" => "/auth/failure?message=#{env['omniauth.error.type']}" }, []] }
      TestStrategy.token_requests = 0
      @app_calls = 0
      app = lambda do |env|
        @app_calls += 1
        @auth = env["omniauth.auth"]
        [200, {}, ["logged in"]]
      end
      @strategy_app = TestStrategy.new(app, OidcLoginCore::Config.strategy_options)
    end

    def teardown
      ENV_VARS.each_key { |k| ENV.delete(k) }
      ENV.update(@saved_env)
    end

    # --- helpers ---------------------------------------------------------------

    # Session state as left by the request phase.
    def login_session(state: "state-1", nonce: "nonce-1")
      { "omniauth.state" => state, "omniauth.nonce" => nonce }
    end

    def claims(**overrides)
      now = Time.now.to_i
      { iss: ISSUER, sub: "user-1", aud: CLIENT_ID, exp: now + 300, iat: now, nonce: "nonce-1",
        preferred_username: "alice", email: "alice@example.test" }.merge(overrides)
    end

    def signed(payload, key: IDP_KEY, kid: "lab")
      jwt = JSON::JWT.new(payload)
      jwt.kid = kid
      jwt.sign(key, :RS256).to_s
    end

    def callback(query, session:, id_token: signed(claims))
      TestStrategy.next_id_token = id_token
      env = Rack::MockRequest.env_for("https://op.test#{CALLBACK}?#{query}")
      env["rack.session"] = session
      @strategy_app.call(env)
    end

    def assert_refused(response, reason: nil)
      status, headers, = response
      assert_equal 0, @app_calls, "the login went through"
      if status == 401
        assert_match(/"event":"login_failed".*"reason":"invalid_state"/, @log.string)
      else
        assert_equal 302, status
        assert_match(%r{\A/auth/failure\?message=}, headers["location"])
        assert_match(/"event":"login_failed"/, @log.string)
      end
      assert_match(reason, @log.string) if reason
    end

    # --- baseline --------------------------------------------------------------

    def test_valid_callback_logs_in
      status, = callback("code=abc&state=state-1", session: login_session)
      assert_equal 200, status
      assert_equal 1, @app_calls
      assert_equal "user-1", @auth["uid"]
      assert_equal "alice", @auth.dig("info", "login")
    end

    # --- state -----------------------------------------------------------------

    def test_missing_state_is_refused_without_a_token_request
      assert_refused callback("code=abc", session: login_session)
      assert_equal 0, TestStrategy.token_requests
    end

    def test_forged_state_is_refused_without_a_token_request
      assert_refused callback("code=abc&state=forged", session: login_session)
      assert_equal 0, TestStrategy.token_requests
    end

    # Login CSRF / code injection: a callback URL from someone else's login,
    # opened in a browser session that did not start that login.
    def test_callback_in_another_session_is_refused
      assert_refused callback("code=abc&state=state-1", session: {})
      assert_equal 0, TestStrategy.token_requests
    end

    def test_replayed_callback_is_refused
      session = login_session
      status, = callback("code=abc&state=state-1", session:)
      assert_equal 200, status

      @app_calls = 0
      assert_refused callback("code=abc&state=state-1", session:)
    end

    # --- nonce -----------------------------------------------------------------

    # An id_token from an earlier login (its nonce) replayed into a new one.
    def test_replayed_id_token_with_old_nonce_is_refused
      assert_refused callback("code=abc&state=state-1", session: login_session(nonce: "nonce-2")),
                     reason: /Nonce does not match/
    end

    def test_id_token_without_nonce_is_refused
      assert_refused callback("code=abc&state=state-1", session: login_session,
                                                        id_token: signed(claims.except(:nonce))),
                     reason: /Nonce does not match/
    end

    # --- issuer, audience, expiry ----------------------------------------------

    def test_wrong_issuer_is_refused
      assert_refused callback("code=abc&state=state-1", session: login_session,
                                                        id_token: signed(claims(iss: "https://evil.test"))),
                     reason: /Issuer does not match/
    end

    def test_wrong_audience_is_refused
      assert_refused callback("code=abc&state=state-1", session: login_session,
                                                        id_token: signed(claims(aud: "another-client"))),
                     reason: /Audience does not match/
    end

    # Checks added by the plugin (IdTokenChecks), not made by the gem.
    def test_token_for_another_client_listing_us_as_audience_is_refused
      assert_refused callback("code=abc&state=state-1", session: login_session,
                                                        id_token: signed(claims(aud: ["another-client", CLIENT_ID]))),
                     reason: /several audiences and no azp/
    end

    def test_token_with_azp_of_another_client_is_refused
      assert_refused callback("code=abc&state=state-1", session: login_session,
                                                        id_token: signed(claims(azp: "another-client"))),
                     reason: /azp another-client is not this client/
    end

    def test_several_audiences_with_our_azp_log_in
      status, = callback("code=abc&state=state-1", session: login_session,
                                                   id_token: signed(claims(aud: [CLIENT_ID, "account"], azp: CLIENT_ID)))
      assert_equal 200, status
    end

    def test_token_issued_in_the_future_is_refused
      assert_refused callback("code=abc&state=state-1", session: login_session,
                                                        id_token: signed(claims(iat: Time.now.to_i + 3600))),
                     reason: /issued in the future/
    end

    def test_expired_id_token_is_refused
      assert_refused callback("code=abc&state=state-1", session: login_session,
                                                        id_token: signed(claims(exp: Time.now.to_i - 5))),
                     reason: /Expired token/
    end

    # --- signature -------------------------------------------------------------

    def test_tampered_payload_is_refused
      header, _payload, signature = signed(claims).split(".")
      forged = Base64.urlsafe_encode64(JSON.generate(claims(sub: "admin-user")), padding: false)
      assert_refused callback("code=abc&state=state-1", session: login_session,
                                                        id_token: [header, forged, signature].join("."))
    end

    def test_token_signed_with_another_key_is_refused
      assert_refused callback("code=abc&state=state-1", session: login_session,
                                                        id_token: signed(claims, key: OTHER_KEY))
    end

    def test_token_signed_with_another_key_and_unknown_kid_is_refused
      assert_refused callback("code=abc&state=state-1", session: login_session,
                                                        id_token: signed(claims, key: OTHER_KEY, kid: "attacker"))
    end

    def test_unsigned_token_is_refused
      assert_refused callback("code=abc&state=state-1", session: login_session,
                                                        id_token: JSON::JWT.new(claims).to_s)
    end

    # alg confusion: HS256 with the IdP's public key as the HMAC secret.
    def test_hmac_token_signed_with_the_public_key_is_refused
      jwt = JSON::JWT.new(claims)
      jwt.kid = "lab"
      token = jwt.sign(IDP_KEY.public_key.to_pem, :HS256).to_s
      assert_refused callback("code=abc&state=state-1", session: login_session, id_token: token)
    end

    def test_garbage_token_is_refused
      assert_refused callback("code=abc&state=state-1", session: login_session, id_token: "not.a.jwt")
    end

    # --- IdP errors ------------------------------------------------------------

    def test_idp_error_is_refused
      assert_refused callback("error=access_denied&error_description=denied&state=state-1",
                              session: login_session),
                     reason: /access_denied/
      assert_equal 0, TestStrategy.token_requests
    end

    def test_missing_code_is_refused
      assert_refused callback("state=state-1", session: login_session), reason: /missing_code/
    end
  end
end
