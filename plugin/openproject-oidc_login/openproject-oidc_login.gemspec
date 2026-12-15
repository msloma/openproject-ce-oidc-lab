# frozen_string_literal: true

require_relative "lib/oidc_login_core/version"

Gem::Specification.new do |s|
  s.name        = "openproject-oidc_login"
  s.version     = OidcLoginCore::VERSION
  s.authors     = ["msloma"]
  s.homepage    = "https://github.com/msloma/openproject-ce-oidc-lab"
  s.summary     = "OpenID Connect login for OpenProject Community Edition"
  s.description = "Adds one OIDC provider (Keycloak, Microsoft Entra ID, ...) to OpenProject CE " \
                  "without the Enterprise SSO add-on: JIT user provisioning, group sync, " \
                  "RP-initiated logout, an SSO access log and an upgrade compatibility check."
  s.license     = "GPL-3.0-only"

  s.files = Dir["{app,config,db,lib}/**/*"] + %w[README.md CHANGELOG.md UPGRADE_CHECKLIST.md SECURITY.md LICENSE openproject-oidc_login.gemspec]
  s.required_ruby_version = ">= 3.3"

  # Already part of the OpenProject bundle (git source in Gemfile.modules),
  # so no new gem is downloaded when building the image.
  s.add_dependency "omniauth-openid-connect"

  s.metadata["homepage_uri"] = s.homepage
  s.metadata["source_code_uri"] = "#{s.homepage}/tree/main/plugin/openproject-oidc_login"
  s.metadata["changelog_uri"] = "#{s.homepage}/blob/main/plugin/openproject-oidc_login/CHANGELOG.md"
  s.metadata["bug_tracker_uri"] = "#{s.homepage}/issues"
  s.metadata["rubygems_mfa_required"] = "true"
end
