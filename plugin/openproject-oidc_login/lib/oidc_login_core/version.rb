# frozen_string_literal: true

# Plugin version, read by the gemspec and the release workflow (tag vX.Y.Z must match).
# Lives in lib/oidc_login_core, outside Zeitwerk, so the gemspec can load it without Rails.
module OidcLoginCore
  VERSION = "0.1.0"
end
