# frozen_string_literal: true

module OpenProject::OidcLogin
  module Hooks
    # Called by Authentication::OmniauthService once the user has been
    # created/updated and activated from the auth hash.
    class UserAuthorizedHook < OpenProject::Hook::Listener
      def omniauth_user_authorized(context)
        auth_hash = context[:auth_hash]
        return unless auth_hash && auth_hash["provider"].to_s == OidcLoginCore::Config::SLUG

        remember_id_token(context[:controller], auth_hash)
        return unless OidcLoginCore::Config.group_sync?

        user = find_user(auth_hash)
        return unless user

        groups = auth_hash.dig("extra", "raw_info", OidcLoginCore::Config.groups_claim)
        OpenProject::OidcLogin::GroupSync.new(user:, claim_values: groups).call

        nil
      rescue StandardError => e
        # Never block a login because of group sync problems.
        Rails.logger.error { "[oidc_login] group sync failed: #{e.class}: #{e.message}" }
        nil
      end

      private

      # Raw id_token for id_token_hint on logout (RP-initiated logout).
      # Kept across the login session reset by Patches::LoginServicePatch.
      def remember_id_token(controller, auth_hash)
        return unless controller

        id_token = auth_hash.dig("credentials", "id_token")
        if id_token.present?
          controller.session[OidcLoginCore::Logout::SESSION_KEY] = id_token
        else
          controller.session.delete(OidcLoginCore::Logout::SESSION_KEY)
        end
      end

      def find_user(auth_hash)
        external_id = auth_hash.dig("info", "uid") || auth_hash["uid"]
        UserAuthProviderLink
          .with_identity_url("#{OidcLoginCore::Config::SLUG}:#{external_id}")
          &.first
          &.principal
      end
    end
  end
end
