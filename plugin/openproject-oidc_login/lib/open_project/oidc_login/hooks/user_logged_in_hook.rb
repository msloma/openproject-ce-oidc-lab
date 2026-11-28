# frozen_string_literal: true

module OpenProject::OidcLogin
  module Hooks
    # Drops a retained id_token when the new session did not come from this
    # plugin (e.g. password login), so logout never sends a stale id_token_hint.
    class UserLoggedInHook < OpenProject::Hook::Listener
      def user_logged_in(context)
        session = context[:session]
        return unless session
        return if session[:omniauth_provider].to_s == OidcLoginCore::Config::SLUG

        session.delete(OidcLoginCore::Logout::SESSION_KEY)
        nil
      end
    end
  end
end
