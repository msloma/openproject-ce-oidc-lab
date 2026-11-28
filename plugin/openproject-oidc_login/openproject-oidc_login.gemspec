# frozen_string_literal: true

Gem::Specification.new do |s|
  s.name        = "openproject-oidc_login"
  s.version     = "0.1.0"
  s.authors     = ["Your Team"]
  s.summary     = "Minimal OpenID Connect login for OpenProject Community Edition"
  s.description = "Adds a single OIDC provider (Keycloak, Microsoft Entra ID, ...) to OpenProject CE " \
                  "with JIT user provisioning and optional group synchronisation."
  s.license     = "GPL-3.0-only"

  s.files = Dir["{app,config,db,lib}/**/*"] + %w[README.md]
  s.required_ruby_version = ">= 3.3"

  # Already part of the OpenProject bundle (git source in Gemfile.modules),
  # so no new gem is downloaded when building the image.
  s.add_dependency "omniauth-openid-connect"

  s.metadata["rubygems_mfa_required"] = "true"
end
