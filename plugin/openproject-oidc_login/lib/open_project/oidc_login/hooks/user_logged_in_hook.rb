# frozen_string_literal: true

module OpenProject::OidcLogin
  module Hooks
    # For sessions that did not come from this plugin (e.g. password login):
    #   * drops a retained id_token, so logout never sends a stale id_token_hint
    #   * logs password sign-ins while password login is restricted (BreakGlass)
    class UserLoggedInHook < OpenProject::Hook::Listener
      def user_logged_in(context)
        session = context[:session]
        return unless session

        provider = session[:omniauth_provider].to_s
        return if provider == OidcLoginCore::Config::SLUG

        session.delete(OidcLoginCore::Logout::SESSION_KEY)
        # Other OmniAuth providers (Enterprise) set their own name: not a password login.
        BreakGlass.password_login(user: context[:user], request: context[:request]) if provider.empty?
        nil
      end
    end
  end
end
