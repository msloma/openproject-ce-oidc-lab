# frozen_string_literal: true

module OpenProject::OidcLogin
  module Hooks
    # Adds the "Continue with ..." button to the login page and the login drop-down,
    # in the same list where OpenProject renders its own SSO providers.
    class LoginButtonHook < OpenProject::Hook::ViewListener
      render_on :view_account_login_auth_provider, partial: "oidc_login/login_button"
    end
  end
end
