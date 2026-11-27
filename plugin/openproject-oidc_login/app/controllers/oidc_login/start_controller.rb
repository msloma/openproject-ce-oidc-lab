# frozen_string_literal: true

module OidcLogin
  # Intermediate page that POSTs to /auth/oidc_login (OmniAuth only accepts POST
  # with a CSRF token, CVE-2015-9284) and widens CSP form-action to the IdP
  # origin, otherwise the browser blocks the redirect after the form submit.
  # Mirrors core's OmniAuthStartController, which only knows AuthPlugin providers.
  class StartController < ::ApplicationController
    include Accounts::RedirectAfterLogin

    skip_before_action :check_if_login_required
    no_authorization_required! :show

    layout "no_menu"

    def show
      return render_404 unless OidcLoginCore::Config.enabled?
      return redirect_after_login(User.current) if User.current.logged?

      append_content_security_policy_directives(form_action: OidcLoginCore::Config.form_action_origins)
      @back_url = params[:back_url].presence
    end
  end
end
