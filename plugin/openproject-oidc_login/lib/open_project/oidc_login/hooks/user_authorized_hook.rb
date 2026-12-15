# frozen_string_literal: true

module OpenProject::OidcLogin
  module Hooks
    # Called by Authentication::OmniauthService once the user has been
    # created/updated and activated from the auth hash.
    class UserAuthorizedHook < OpenProject::Hook::Listener
      def omniauth_user_authorized(context)
        auth_hash = context[:auth_hash]
        return unless auth_hash && auth_hash["provider"].to_s == OidcLoginCore::Config::SLUG

        controller = context[:controller]
        rack_env = controller&.request&.env
        remember_id_token(controller, auth_hash)
        link = find_link(auth_hash)
        user = link&.principal
        log_provisioning(rack_env, auth_hash, link, user)
        log_success(rack_env, auth_hash, user)
        sync_groups(rack_env, auth_hash, user) if user && OidcLoginCore::Config.group_sync?

        nil
      rescue StandardError => e
        # Never block a login because of the plugin's own bookkeeping.
        Rails.logger.error { "[oidc_login] after-login steps failed: #{e.class}: #{e.message}" }
        nil
      end

      private

      def log_success(rack_env, auth_hash, user)
        OidcLoginCore::AccessLog.mark_logged!(rack_env)
        OidcLoginCore::AccessLog.event(:login_succeeded, logger: Rails.logger, request: rack_env,
                                                         uid: external_id(auth_hash),
                                                         user_id: user&.id, login: user&.login,
                                                         admin: user&.admin? || nil)
      end

      # JIT provisioning: user_created when this callback created the user,
      # identity_linked when it linked the IdP identity to an existing user
      # (same login or e-mail with oauth_allow_remapping_of_existing_users, or an
      # invitation). Core does both inside OmniauthService without a hook of its
      # own, so compare creation times with the start of the callback.
      def log_provisioning(rack_env, auth_hash, link, user)
        started = rack_env && rack_env[OidcLoginCore::AccessLog::CALLBACK_STARTED_KEY]
        return unless started && link && user

        event = if created_since?(user, started) then :user_created
                elsif created_since?(link, started) then :identity_linked
                end
        return unless event

        OidcLoginCore::AccessLog.event(event, logger: Rails.logger, request: rack_env,
                                              uid: external_id(auth_hash), user_id: user.id, login: user.login,
                                              admin: user.admin? || nil)
      rescue StandardError => e
        Rails.logger.error { "[oidc_login] provisioning log failed: #{e.class}: #{e.message}" }
      end

      # 1 ms of slack: the database keeps microseconds, Ruby times have nanoseconds.
      def created_since?(record, time)
        record.respond_to?(:created_at) && record.created_at.present? && record.created_at >= time - 0.001
      end

      def sync_groups(rack_env, auth_hash, user)
        claim = OidcLoginCore::Config.groups_claim
        raw_info = auth_hash.dig("extra", "raw_info") || {}
        # Entra group overage: the claim is replaced by a Graph pointer. Syncing an
        # absent claim would remove every managed membership, so leave them alone.
        return if raw_info[claim].nil? && raw_info.dig("_claim_names", claim)

        groups = raw_info[claim]
        changes = OpenProject::OidcLogin::GroupSync.new(user:, claim_values: groups).call
        return if changes.nil? || (changes[:added].empty? && changes[:removed].empty?)

        OidcLoginCore::AccessLog.event(:groups_synced, logger: Rails.logger, request: rack_env,
                                                       user_id: user.id, login: user.login,
                                                       added: changes[:added], removed: changes[:removed],
                                                       created: changes[:created])
      rescue StandardError => e
        # Never block a login because of group sync problems.
        Rails.logger.error { "[oidc_login] group sync failed: #{e.class}: #{e.message}" }
      end

      def external_id(auth_hash) = auth_hash.dig("info", "uid") || auth_hash["uid"]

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

      def find_link(auth_hash)
        UserAuthProviderLink
          .with_identity_url("#{OidcLoginCore::Config::SLUG}:#{external_id(auth_hash)}")
          &.first
      end
    end
  end
end
