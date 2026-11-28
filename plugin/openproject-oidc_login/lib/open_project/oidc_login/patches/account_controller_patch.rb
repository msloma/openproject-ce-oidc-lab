# frozen_string_literal: true

module OpenProject::OidcLogin
  module Patches
    # RP-initiated logout. Core only runs a provider's single_sign_out_callback
    # for AuthPlugin providers (Enterprise-gated), so the plugin hooks into
    # perform_post_logout, which runs after the local session has been ended.
    # Without an end_session_endpoint it falls through to the core behaviour.
    module AccountControllerPatch
      private

      def perform_post_logout(prev_session, prev_user)
        url = OidcLoginCore::Logout.redirect_url(
          provider: prev_session[:omniauth_provider],
          id_token: prev_session[OidcLoginCore::Logout::SESSION_KEY],
          post_logout_redirect_uri: OidcLoginCore::Config.post_logout_redirect_uri,
          discover: -> { OpenProject::OidcLogin::EndSessionDiscovery.call }
        )
        log_oidc_logout(prev_session, prev_user, idp: !url.nil?)
        return super if url.nil?

        Rails.logger.info { "[oidc_login] RP-initiated logout for user ##{prev_user&.id}" }
        redirect_to url, allow_other_host: true
      end

      def log_oidc_logout(prev_session, prev_user, idp:)
        return unless prev_session[:omniauth_provider].to_s == OidcLoginCore::Config::SLUG
        return unless prev_user&.logged?

        OidcLoginCore::AccessLog.event(:logout, logger: Rails.logger, request: request.env,
                                                user_id: prev_user.id, login: prev_user.login, idp:)
      end
    end
  end
end
