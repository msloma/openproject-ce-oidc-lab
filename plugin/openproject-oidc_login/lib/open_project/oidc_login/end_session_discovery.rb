# frozen_string_literal: true

module OpenProject::OidcLogin
  # Looks up end_session_endpoint in the issuer's discovery document.
  # The OmniAuth strategy only discovers inside the middleware (login requests),
  # logout runs in AccountController, so discovery is done here and cached.
  # Returns nil when the IdP does not support RP-initiated logout or discovery
  # fails: the caller then falls back to a local logout.
  module EndSessionDiscovery
    CACHE_TTL = 1.hour

    module_function

    def call(issuer = OidcLoginCore::Config.issuer)
      return if issuer.blank?

      Rails.cache.fetch(["oidc_login", "end_session_endpoint", issuer], expires_in: CACHE_TTL, skip_nil: true) do
        ::OpenIDConnect::Discovery::Provider::Config.discover!(issuer).end_session_endpoint.presence
      end
    rescue StandardError => e
      Rails.logger.warn { "[oidc_login] end_session_endpoint discovery failed, logging out locally: #{e.message}" }
      nil
    end
  end
end
