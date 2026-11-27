# frozen_string_literal: true

module OpenProject::OidcLogin
  module Patches
    # Users::LoginService resets the session on login and only keeps a fixed list
    # of keys (plus AuthPlugin's retain_from_session, which is Enterprise-gated
    # and so never applies to this plugin). Keep the id_token stored by
    # UserAuthorizedHook so logout can send it as id_token_hint.
    module LoginServicePatch
      private

      def default_retained_keys
        super + [OidcLoginCore::Logout::SESSION_KEY]
      end
    end
  end
end
