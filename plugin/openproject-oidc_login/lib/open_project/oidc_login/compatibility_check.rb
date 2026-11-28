# frozen_string_literal: true

module OpenProject::OidcLogin
  # Rails side of OidcLoginCore::Compatibility: runs the checks at boot and
  # builds the full report for `rake openproject_oidc_login:check`.
  module CompatibilityCheck
    C = OidcLoginCore::Compatibility

    module_function

    # Constants and methods, from config.to_prepare (before the patches are applied).
    # Only once per process: core classes do not change on a code reload.
    def boot!
      return if @booted

      @booted = true
      return unless run_at_boot?

      warning = C.version_warning(core_version)
      Rails.logger.warn { "[oidc_login] #{warning}" } if warning
      C.enforce!(C.run(C.runtime_checks), logger: Rails.logger)
    end

    # Routes, from config.after_initialize.
    def boot_routes!
      return unless run_at_boot?
      return if C.blocked?

      C.enforce!(C.run(C.route_checks(recognize: method(:recognize))), logger: Rails.logger)
    end

    # All checks, including the source greps. Returns the results.
    def full_report(root: Rails.root)
      C.run(C.runtime_checks +
            C.route_checks(recognize: method(:recognize)) +
            C.i18n_checks(exists: ->(key) { I18n.exists?(key, :en) }) +
            C.source_checks(root))
    end

    def core_version
      ::OpenProject::VERSION.to_semver
    rescue StandardError
      ::OpenProject::VERSION.to_s
    end

    def run_at_boot?
      OidcLoginCore::Config.configured? && C.mode != "off"
    end

    def recognize(path)
      Rails.application.routes.recognize_path(path, method: :get)
    end
  end
end
