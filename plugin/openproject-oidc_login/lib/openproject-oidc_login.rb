# frozen_string_literal: true

# Gem entry point, loaded by Bundler.require before Rails initializers run.
#
# lib/oidc_login_core contains code that must exist while the middleware stack
# is being built (configuration + OmniAuth strategy). It must NOT be managed by
# Zeitwerk: the engine tells the autoloader to ignore it (see Engine). It can't be
# done here: Rails.application does not exist yet during Bundler.require.

require_relative "oidc_login_core/version"
require_relative "oidc_login_core/compatibility"
require_relative "oidc_login_core/config"
require_relative "oidc_login_core/access_log"
require_relative "oidc_login_core/password_login"
require_relative "oidc_login_core/logout"
require_relative "oidc_login_core/pkce"
require_relative "oidc_login_core/rate_limit"
require_relative "oidc_login_core/id_token_checks"
require_relative "oidc_login_core/strategy"

require "open_project/oidc_login"
