# frozen_string_literal: true

require "json"
require "uri"
require_relative "compatibility"

module OidcLoginCore
  # All configuration comes from OIDC_LOGIN_* environment variables.
  # Kept free of Rails dependencies (except #redirect_uri) so it can be unit-tested
  # with plain Ruby: see test/config_test.rb.
  module Config
    SLUG = "oidc_login"
    PREFIX = "OIDC_LOGIN_"
    TRUE_VALUES = %w[1 true yes on].freeze

    module_function

    def fetch(key, default = nil, env: ENV)
      value = env["#{PREFIX}#{key}"]
      value.nil? || value.strip.empty? ? default : value.strip
    end

    def flag(key, default = false, env: ENV)
      value = fetch(key, nil, env:)
      value.nil? ? default : TRUE_VALUES.include?(value.downcase)
    end

    # Configured by the environment. The boot-time compatibility check can still
    # switch the plugin off, see #enabled?.
    def configured?(env: ENV)
      flag("ENABLED", env:) && !issuer(env:).nil? && !client_id(env:).nil?
    end

    def enabled?(env: ENV)
      configured?(env:) && !Compatibility.blocked?
    end

    def issuer(env: ENV)         = fetch("ISSUER", env:)
    def client_id(env: ENV)      = fetch("CLIENT_ID", env:)
    def client_secret(env: ENV)  = fetch("CLIENT_SECRET", env:)
    def display_name(env: ENV)   = fetch("DISPLAY_NAME", "Single Sign-On", env:)
    def allow_http?(env: ENV)    = flag("ALLOW_HTTP", env:)

    # Claim used as the stable external id. Keycloak: "sub". Entra ID: "oid"
    # (Entra's "sub" is pairwise per application, "oid" is the object id).
    def uid_claim(env: ENV)      = fetch("UID_CLAIM", "sub", env:)
    def login_claim(env: ENV)    = fetch("LOGIN_CLAIM", "preferred_username", env:)
    def email_claims(env: ENV)   = list(fetch("EMAIL_CLAIMS", "email,upn,preferred_username", env:))
    def groups_claim(env: ENV)   = fetch("GROUPS_CLAIM", "groups", env:)

    # PKCE S256 in the authorization code flow, on top of the client secret.
    # Keycloak and Entra ID accept it from confidential clients. Turn it off only
    # for an IdP that rejects the code_challenge parameters.
    def pkce?(env: ENV)          = flag("PKCE", true, env:)

    def scope(env: ENV)
      list(fetch("SCOPE", "openid email profile", env:)).map(&:to_sym)
    end

    # --- Group synchronisation -------------------------------------------------

    def group_sync?(env: ENV)    = flag("GROUP_SYNC", env:)
    def group_create?(env: ENV)  = flag("GROUP_CREATE", true, env:)

    # Only OpenProject groups starting with this prefix are managed by the plugin.
    # Memberships of other groups are never touched.
    def group_prefix(env: ENV)   = fetch("GROUP_PREFIX", "op-", env:)

    # Optional JSON object mapping claim values to OpenProject group names.
    # Needed for Entra ID, which emits group object ids (GUIDs) by default:
    #   OIDC_LOGIN_GROUP_MAP={"1b2c...-guid":"op-developers"}
    def group_map(env: ENV)
      raw = fetch("GROUP_MAP", nil, env:)
      return {} if raw.nil?

      parsed = JSON.parse(raw)
      parsed.is_a?(Hash) ? parsed.transform_keys(&:to_s).transform_values(&:to_s) : {}
    rescue JSON::ParserError
      warn "[oidc_login] OIDC_LOGIN_GROUP_MAP is not valid JSON, ignoring it"
      {}
    end

    # Translate the raw groups claim into the list of OpenProject group names
    # the user should belong to (mapped, de-slashed, prefix-filtered).
    def managed_group_names(claim_values, env: ENV)
      prefix = group_prefix(env:)
      mapping = group_map(env:)

      Array(claim_values)
        .map { |value| mapping.fetch(value.to_s, value.to_s) }
        .map { |name| name.delete_prefix("/") } # Keycloak full-path group names
        .select { |name| !prefix.empty? && name.start_with?(prefix) }
        .uniq
    end

    # --- OmniAuth --------------------------------------------------------------

    def strategy_options(env: ENV)
      uri = URI.parse(issuer(env:))

      {
        name: SLUG,
        issuer: issuer(env:),
        discovery: true, # endpoints + JWKS from .well-known, id_token signature verified
        scope: scope(env:),
        response_type: "code",
        send_nonce: true,
        prompt: fetch("PROMPT", nil, env:),
        client_auth_method: fetch("CLIENT_AUTH_METHOD", "basic", env:).to_sym,
        client_options: {
          identifier: client_id(env:),
          secret: client_secret(env:),
          scheme: uri.scheme,
          host: uri.host,
          port: uri.port
        }
      }
    end

    # --- Logout ----------------------------------------------------------------

    # RP-initiated logout: on logout also end the IdP session through the
    # end_session_endpoint. Falls back to a local logout when the IdP has none.
    def logout_at_idp?(env: ENV) = flag("LOGOUT_AT_IDP", true, env:)

    # Override for IdPs whose discovery document lacks end_session_endpoint.
    def end_session_endpoint(env: ENV) = fetch("END_SESSION_ENDPOINT", nil, env:)

    # Where the IdP sends the browser after logout. Must be allowed at the IdP:
    # Keycloak "Valid post logout redirect URIs", Entra one of the app's redirect URIs.
    def post_logout_redirect_uri(env: ENV)
      fetch("POST_LOGOUT_REDIRECT_URI", nil, env:) || begin
        root = OpenProject::Configuration.rails_relative_url_root.to_s
        "#{Setting.protocol}://#{Setting.host_name}#{root}/"
      end
    end

    # Origins the login form may POST/redirect to (CSP form-action).
    def form_action_origins(env: ENV)
      [issuer(env:), *list(fetch("ADDITIONAL_FORM_ACTION_URLS", "", env:))]
        .filter_map { |url| origin(url) }
        .uniq
    end

    def redirect_uri(env: ENV)
      fetch("REDIRECT_URI", nil, env:) || begin
        root = OpenProject::Configuration.rails_relative_url_root.to_s
        "#{Setting.protocol}://#{Setting.host_name}#{root}/auth/#{SLUG}/callback"
      end
    end

    def origin(url)
      uri = URI.parse(url.to_s)
      return unless %w[http https].include?(uri.scheme) && uri.host

      default_port = uri.scheme == "https" ? 443 : 80
      port = uri.port && uri.port != default_port ? ":#{uri.port}" : ""
      "#{uri.scheme}://#{uri.host}#{port}"
    rescue URI::InvalidURIError
      nil
    end

    def list(value)
      value.to_s.split(/[\s,]+/).reject(&:empty?)
    end
  end
end
