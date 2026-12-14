# frozen_string_literal: true

require "base64"
require "json"
require "omniauth/openid_connect"
require_relative "id_token_checks"

module OidcLoginCore
  # OmniAuth strategy built on the OIDC strategy already bundled with OpenProject
  # (opf/omniauth-openid-connect). It only adds:
  #   * configurable uid / login / email claims
  #   * merged id_token + userinfo claims in extra.raw_info (Entra puts groups and
  #     oid only in the id_token, Keycloak can put them in both)
  #   * lazy redirect_uri + AuthProvider record creation (needs the database)
  #   * PKCE S256 (see Pkce), which the opf strategy does not support
  #   * id_token azp and iat checks (see IdTokenChecks)
  #
  # Its auth hash is consumed by OpenProject core's OmniAuthLoginController via
  # the regular /auth/:provider/callback route.
  class Strategy < ::OmniAuth::Strategies::OpenIDConnect
    option :name, Config::SLUG

    # OpenProject's auth_plugins module registers OmniAuth::Strategies::OpenIDConnect
    # through OmniAuth::FlexibleBuilder, which extends that class with
    # OmniAuth::FlexibleStrategyClass. Its `new` is inherited by this subclass and
    # extends every instance with OmniAuth::FlexibleStrategy, whose
    # on_request_path?/on_callback_path? only match providers from
    # AuthPlugin.providers (Enterprise-gated). In CE /auth/oidc_login would then
    # never match and fall through to the core route (404). Build plain instances.
    def self.new(*args, **kwargs, &block)
      instance = allocate
      instance.send(:initialize, *args, **kwargs, &block)
      instance
    end

    # The middleware is mounted before the compatibility check runs, so a plugin
    # switched off by the check still has to refuse logins here.
    def request_phase
      return fail!(:oidc_login_unavailable) unless Config.enabled?

      prepare!
      super
    end

    def callback_phase
      return fail!(:oidc_login_unavailable) unless Config.enabled?

      prepare!
      # Lets the after-login hook tell a user or identity link created by this
      # callback (JIT provisioning) from an existing one.
      env[AccessLog::CALLBACK_STARTED_KEY] = Time.now
      AccessLog.take_denial # drop a reason left over by an earlier request on this thread
      # Always taken out of the session: a verifier is valid for one code only.
      # Not handed to the client here: the client must be built after the
      # parent's discover! has set the endpoints (see #client).
      @pkce_code_verifier = session.delete(Pkce::SESSION_KEY)
      response = super
      log_unlogged_callback(response) unless AccessLog.logged?(env)
      response
    end

    # Every OIDC flow error ends here (state/CSRF mismatch, IdP error, token or
    # id_token validation, plugin disabled) before OmniAuth's failure endpoint.
    def fail!(message_key, exception = nil)
      unless AccessLog.logged?(env)
        AccessLog.mark_logged!(env)
        AccessLog.event(:login_failed, logger: ::Rails.logger, request: env,
                                       phase: on_callback_path? ? "callback" : "request",
                                       reason: [message_key, exception&.message].compact.join(": "))
      end
      super
    end

    # Request phase: called by the opf strategy's #authorize_uri.
    def authorize_options
      return super unless Config.pkce?

      verifier = Pkce.generate_verifier
      session[Pkce::SESSION_KEY] = verifier
      super.merge(code_challenge: Pkce.challenge(verifier), code_challenge_method: Pkce::METHOD)
    end

    # The opf strategy memoizes its client in @client: extend it once so the
    # token request carries the PKCE code_verifier read in #callback_phase.
    def client
      @client ||= super.extend(Pkce::TokenRequest).tap { |c| c.pkce_code_verifier = @pkce_code_verifier }
    end

    def uid
      user_claims[Config.uid_claim].presence&.to_s || super
    end

    def info
      base = super
      base.merge(
        uid:,
        login: user_claims[Config.login_claim].presence,
        email: Config.email_claims.lazy.map { |c| user_claims[c].presence }.find(&:itself) || base[:email],
        first_name: user_claims["given_name"].presence || base[:first_name],
        last_name: user_claims["family_name"].presence || base[:last_name]
      ).compact
    end

    def extra
      warn_on_group_overage
      super.merge(raw_info: user_claims)
    end

    # id_token claims, overridden by userinfo claims.
    # The id_token signature/issuer/audience/nonce were already verified by the
    # parent strategy (discovery: true => verify_id_token: true).
    # Not named `claims`: the opf strategy already has #claims (the OIDC "claims"
    # request parameter, see OpenIDConnect::Claims) and calls it while building
    # the authorize URL, which would fetch a token before the user has logged in.
    def user_claims
      @user_claims ||= id_token_claims.merge(userinfo_claims)
    end

    private

    # The opf strategy's id_token check (signature, iss, aud, exp, nonce), then
    # ours (azp, iat), see IdTokenChecks. Private in the opf gem: the
    # id_token_verification compatibility check and test/callback_security_test.rb
    # catch a rename.
    def verify_id_token!
      result = super
      IdTokenChecks.verify!(id_token.raw_attributes, client_id: options.client_options.identifier)
      result
    end

    # The callback ended without a logged outcome:
    #   * an auth hash was built, so core's callback controller ran but
    #     Hooks::UserAuthorizedHook never fired: OpenProject refused the user
    #     (locked, registration disabled, invalid attributes, ...)
    #   * no auth hash: the opf strategy answered on its own, e.g. a plain 401
    #     for a missing or forged state parameter (no fail! call)
    def log_unlogged_callback(response)
      AccessLog.mark_logged!(env)
      status, headers, = response
      auth = env["omniauth.auth"]

      denial = AccessLog.take_denial
      if auth
        location = headers && (headers["location"] || headers["Location"])
        reason = denial || (location ? "redirected to #{URI.parse(location.to_s).path}" : "status #{status}")
        AccessLog.event(:login_denied, logger: ::Rails.logger, request: env,
                                       uid: auth["uid"], login: auth.dig("info", "login"), reason:)
      else
        reason = status.to_i == 401 ? "invalid_state" : "status #{status}"
        AccessLog.event(:login_failed, logger: ::Rails.logger, request: env, phase: "callback", reason:)
      end
    rescue StandardError => e
      ::Rails.logger.error { "[oidc_login] access log failed: #{e.class}: #{e.message}" }
    end

    def prepare!
      options.client_options.redirect_uri ||= Config.redirect_uri
      ensure_auth_provider!
    end

    # OpenProject links users to providers through AuthProvider records
    # (UserAuthProviderLink). Without one, user creation raises RecordNotFound.
    def ensure_auth_provider!
      ::PluginAuthProvider.find_or_create_by!(slug: Config::SLUG) do |provider|
        provider.display_name = Config.display_name
        provider.available = true
        provider.creator = ::User.system
      end
    end

    def userinfo_claims
      user_info.raw_attributes.to_h.transform_keys(&:to_s)
    rescue StandardError => e
      ::Rails.logger.warn { "[oidc_login] userinfo not available: #{e.message}" }
      {}
    end

    def id_token_claims
      raw = access_token.id_token
      return {} if raw.blank?

      payload = raw.split(".")[1].to_s
      payload += "=" * ((4 - (payload.length % 4)) % 4)
      JSON.parse(Base64.urlsafe_decode64(payload))
    rescue StandardError => e
      ::Rails.logger.warn { "[oidc_login] could not decode id_token claims: #{e.message}" }
      {}
    end

    # Entra ID: above ~200 groups the token contains a pointer to Graph instead
    # of the groups claim. Not handled in this skeleton.
    def warn_on_group_overage
      return unless user_claims.dig("_claim_names", Config.groups_claim)

      ::Rails.logger.warn do
        "[oidc_login] groups overage for uid=#{uid}: groups must be fetched from Microsoft Graph (not implemented), " \
          "group memberships left unchanged"
      end
    end
  end
end
