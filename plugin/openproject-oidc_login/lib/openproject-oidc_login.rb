# frozen_string_literal: true

# Gem entry point, loaded by Bundler.require before Rails initializers run.
#
# lib/oidc_login_core contains code that must exist while the middleware stack
# is being built (configuration + OmniAuth strategy). It must NOT be managed by
# Zeitwerk: reloadable constants cannot be used during initialization.
core_dir = File.expand_path("oidc_login_core", __dir__)
Rails.autoloaders.main.ignore(core_dir) if defined?(Rails) && Rails.respond_to?(:autoloaders)

require_relative "oidc_login_core/compatibility"
require_relative "oidc_login_core/config"
require_relative "oidc_login_core/logout"
require_relative "oidc_login_core/strategy"

require "open_project/oidc_login"
