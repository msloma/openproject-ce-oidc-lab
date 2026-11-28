# frozen_string_literal: true

# Gem entry point, loaded by Bundler.require before Rails initializers run.
#
# lib/oidc_login_core contains code that must exist while the middleware stack
# is being built (configuration + OmniAuth strategy). It must NOT be managed by
# Zeitwerk: reloadable constants cannot be used during initialization. The
# Zeitwerk ignore is set up by the engine (Rails.application does not exist
# yet when Bundler.require loads this file, so Rails.autoloaders is unusable).
require_relative "oidc_login_core/compatibility"
require_relative "oidc_login_core/config"
require_relative "oidc_login_core/logout"
require_relative "oidc_login_core/strategy"

require "open_project/oidc_login"
