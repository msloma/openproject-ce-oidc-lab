# frozen_string_literal: true

Rails.application.routes.draw do
  # /auth/oidc_login          -> handled by the OmniAuth middleware (request phase)
  # /auth/oidc_login/callback -> OmniAuth middleware, then core omni_auth_login#callback
  get "/oidc_login/start", to: "oidc_login/start#show", as: "oidc_login_start"

  # Administration > Authentication > SSO access log
  get "/admin/oidc_login/access_events", to: "oidc_login/access_events#index", as: "oidc_login_access_events"
end
