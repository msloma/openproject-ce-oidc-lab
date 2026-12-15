# frozen_string_literal: true

module OidcLoginCore
  # Checks that the OpenProject core internals this plugin relies on still exist.
  #
  # The plugin cannot use the public (Enterprise-gated) AuthPlugin API, so it
  # depends on core classes, methods, hooks and routes that OpenProject may
  # rename in any release. This module turns "SSO silently broke after an
  # upgrade" into a clear error at boot, and into a failing CI job.
  #
  # Two kinds of checks:
  #   * runtime checks (#runtime_checks): constants, methods and arities. Cheap,
  #     run at every boot from the engine.
  #   * route and translation checks (#route_checks, #i18n_checks): rake task only.
  #   * source checks (#source_checks): grep core sources for hook calls and
  #     params that cannot be seen by reflection. Run by the rake task
  #     `openproject_oidc_login:check` (and in CI), not at boot.
  #
  # Boot behaviour is set by OIDC_LOGIN_COMPATIBILITY_CHECK:
  #   disable (default)  log an error and switch the plugin off: no SSO button,
  #                      no patches, password login keeps working
  #   strict             raise at boot (use in CI / staging)
  #   warn               log an error and keep the plugin on
  #   off                skip the boot check
  #
  # Plain Ruby (no Rails) so it can be unit-tested: see test/compatibility_test.rb.
  module Compatibility
    class Error < StandardError; end

    MODES = %w[disable strict warn off].freeze
    DEFAULT_MODE = "disable"

    # OpenProject major versions this plugin release was verified against.
    # Other versions only produce a warning: the checks below are what count.
    TESTED_MAJOR_VERSIONS = [18].freeze

    # Our own modules are skipped when looking for core methods, otherwise a
    # prepended patch would make its own target look present.
    PLUGIN_NAMESPACES = %w[OpenProject::OidcLogin OidcLoginCore].freeze

    Check = Struct.new(:name, :description, :probe, keyword_init: true)

    # ok: true/false. detail: why it failed (nil when ok).
    Result = Struct.new(:name, :description, :ok, :detail, keyword_init: true) do
      def to_s
        "#{ok ? 'ok  ' : 'FAIL'} #{name}: #{ok ? description : detail}"
      end
    end

    @blocked_reason = nil

    module_function

    # --- State -----------------------------------------------------------------

    def mode(env: ENV)
      value = env["#{Config::PREFIX}COMPATIBILITY_CHECK"].to_s.strip.downcase
      MODES.include?(value) ? value : DEFAULT_MODE
    end

    def blocked?
      !@blocked_reason.nil?
    end

    def blocked_reason
      @blocked_reason
    end

    def block!(reason)
      @blocked_reason = reason
    end

    def reset!
      @blocked_reason = nil
    end

    # --- Running checks --------------------------------------------------------

    def run(checks)
      checks.map do |check|
        outcome = begin
          check.probe.call
        rescue StandardError => e
          "#{e.class}: #{e.message}"
        end

        ok = outcome == true
        Result.new(name: check.name, description: check.description, ok:,
                   detail: ok ? nil : (outcome.is_a?(String) ? outcome : "check returned #{outcome.inspect}"))
      end
    end

    def failures(results) = results.reject(&:ok)

    # Applies the configured mode to failed results at boot.
    # Returns :ok, :disabled or :warned. Raises Error in strict mode.
    def enforce!(results, logger:, env: ENV)
      failed = failures(results)
      return :ok if failed.empty?

      summary = "OpenProject core is not compatible with openproject-oidc_login " \
                "(#{failed.size} check(s) failed):\n" + failed.map { |r| "  - #{r}" }.join("\n")

      case mode(env:)
      when "strict"
        raise Error, summary
      when "warn"
        logger.error("[oidc_login] #{summary}\n  OIDC_LOGIN_COMPATIBILITY_CHECK=warn: keeping the plugin enabled")
        :warned
      else
        block!(failed.map(&:name).join(", "))
        logger.error("[oidc_login] #{summary}\n  The plugin is DISABLED, password login still works. " \
                     "Run `rake openproject_oidc_login:check` for details.")
        :disabled
      end
    end

    def version_warning(version_string)
      major = version_string.to_s[/\A\d+/]&.to_i
      return if major && TESTED_MAJOR_VERSIONS.include?(major)

      "OpenProject #{version_string} is not a tested version " \
        "(tested majors: #{TESTED_MAJOR_VERSIONS.join(', ')}); relying on the compatibility checks"
    end

    # --- Helpers usable by probes ----------------------------------------------

    def constant(name)
      Object.const_get(name)
    rescue NameError
      nil
    end

    def plugin_module?(mod)
      name = mod.name.to_s
      PLUGIN_NAMESPACES.any? { |ns| name == ns || name.start_with?("#{ns}::") }
    end

    # The UnboundMethod for `method_name` as defined by core (any ancestor that
    # is not one of the plugin's own modules), public or private. nil if absent.
    def core_instance_method(klass, method_name)
      owner = klass.ancestors.find do |mod|
        next false if plugin_module?(mod)

        mod.method_defined?(method_name, false) || mod.private_method_defined?(method_name, false) ||
          mod.protected_method_defined?(method_name, false)
      end
      owner&.instance_method(method_name)
    end

    # Probe helper: true, or a message naming what is missing.
    def require_constant(name, &block)
      klass = constant(name)
      return "#{name} is not defined" unless klass

      block ? block.call(klass) : true
    end

    def require_instance_method(class_name, method_name, arity: nil)
      require_constant(class_name) do |klass|
        method = core_instance_method(klass, method_name)
        next "#{class_name}##{method_name} is not defined by core" unless method
        next "#{class_name}##{method_name} takes #{method.arity} argument(s), expected #{arity}" if arity && method.arity != arity

        true
      end
    end

    def require_class_method(class_name, method_name)
      require_constant(class_name) do |klass|
        klass.respond_to?(method_name, true) ? true : "#{class_name}.#{method_name} is not defined"
      end
    end

    # --- Runtime checks (boot) -------------------------------------------------

    def runtime_checks
      [
        Check.new(name: "callback_controller",
                  description: "OmniAuthLoginController#callback handles /auth/:provider/callback",
                  probe: -> { require_instance_method("OmniAuthLoginController", :callback, arity: 0) }),
        Check.new(name: "omniauth_service",
                  description: "Authentication::OmniauthService provisions users from the auth hash",
                  probe: -> { require_constant("Authentication::OmniauthService") }),
        Check.new(name: "plugin_auth_provider",
                  description: "PluginAuthProvider records link users to the provider",
                  probe: -> { require_class_method("PluginAuthProvider", :find_or_create_by!) }),
        Check.new(name: "user_auth_provider_link",
                  description: "UserAuthProviderLink.with_identity_url finds users by external id",
                  probe: -> { require_class_method("UserAuthProviderLink", :with_identity_url) }),
        Check.new(name: "hook_listeners",
                  description: "OpenProject::Hook::Listener and ViewListener.render_on",
                  probe: lambda {
                    result = require_constant("OpenProject::Hook::Listener")
                    result == true ? require_class_method("OpenProject::Hook::ViewListener", :render_on) : result
                  }),
        Check.new(name: "group_services",
                  description: "Groups::CreateService and Groups::UpdateService for group sync",
                  probe: lambda {
                    %w[Groups::CreateService Groups::UpdateService Group].each do |name|
                      result = require_constant(name)
                      return result unless result == true
                    end
                    require_class_method("User", :system)
                  }),
        Check.new(name: "host_settings",
                  description: "Setting.protocol, Setting.host_name and Configuration.rails_relative_url_root build the redirect URI",
                  probe: lambda {
                    %i[protocol host_name].each do |m|
                      result = require_class_method("Setting", m)
                      return result unless result == true
                    end
                    require_class_method("OpenProject::Configuration", :rails_relative_url_root)
                  }),
        Check.new(name: "content_security_policy",
                  description: "ApplicationController#append_content_security_policy_directives",
                  probe: -> { require_instance_method("ApplicationController", :append_content_security_policy_directives, arity: 1) }),
        Check.new(name: "admin_page",
                  description: "ApplicationController#require_admin and PaginationHelper for the SSO access log page",
                  probe: lambda {
                    result = require_instance_method("ApplicationController", :require_admin)
                    %i[pagination_links_full page_param per_page_param].each do |m|
                      break result unless result == true

                      result = require_instance_method("PaginationHelper", m)
                    end
                    result
                  }),
        Check.new(name: "logout_hook_point",
                  description: "AccountController#perform_post_logout(prev_session, prev_user) for RP-initiated logout",
                  probe: -> { require_instance_method("AccountController", :perform_post_logout, arity: 2) }),
        Check.new(name: "login_session_retention",
                  description: "Users::LoginService#default_retained_keys keeps the id_token across login",
                  probe: -> { require_instance_method("Users::LoginService", :default_retained_keys, arity: 0) }),
        Check.new(name: "openid_connect_strategy",
                  description: "omniauth-openid-connect strategy (opf fork) bundled with core",
                  probe: lambda {
                    %i[request_phase callback_phase user_info access_token].each do |m|
                      result = require_instance_method("OmniAuth::Strategies::OpenIDConnect", m)
                      return result unless result == true
                    end
                    require_class_method("OpenIDConnect::Discovery::Provider::Config", :discover!)
                  }),
        # Extra id_token checks (azp, iat) run after the gem's own, see IdTokenChecks.
        Check.new(name: "id_token_verification",
                  description: "opf strategy #verify_id_token! and #id_token (private), extra azp/iat checks",
                  probe: lambda {
                    %i[verify_id_token! id_token].each do |m|
                      result = require_instance_method("OmniAuth::Strategies::OpenIDConnect", m, arity: 0)
                      return result unless result == true
                    end
                    true
                  }),
        # PKCE: the code_challenge is added to the strategy's authorize options,
        # the code_verifier to rack-oauth2's token request (see Pkce).
        Check.new(name: "pkce_hooks",
                  description: "opf strategy #authorize_options and #client, rack-oauth2 Client#access_token!",
                  probe: lambda {
                    %i[authorize_options client].each do |m|
                      result = require_instance_method("OmniAuth::Strategies::OpenIDConnect", m, arity: 0)
                      return result unless result == true
                    end
                    require_instance_method("Rack::OAuth2::Client", :access_token!)
                  })
      ]
    end

    # Needs loaded routes: rake task / CI only (Rails 8 loads routes lazily).
    #   recognize: ->(path) { Rails.application.routes.recognize_path(path, method: :get) }
    def route_checks(recognize:)
      [
        Check.new(name: "callback_route",
                  description: "/auth/#{Config::SLUG}/callback routes to omni_auth_login#callback",
                  probe: lambda {
                    route = recognize.call("/auth/#{Config::SLUG}/callback")
                    if route[:controller].to_s == "omni_auth_login" && route[:action].to_s == "callback"
                      true
                    else
                      "/auth/#{Config::SLUG}/callback routes to #{route[:controller]}##{route[:action]}"
                    end
                  })
      ]
    end

    # Password login off with an emergency admin (OidcLoginCore::PasswordLogin).
    # Rake task only: if core changes this, SSO keeps working and only the
    # break-glass extras (access log events, takeover guard) stop, so it must
    # not switch the plugin off at boot.
    #   recognize: as for #route_checks
    def password_login_checks(recognize:)
      [
        Check.new(name: "password_login_policy",
                  description: "Users::PasswordLogin (mode, restricted?, allowed?, bypass?) decides who may use a password",
                  probe: lambda {
                    require_constant("Users::PasswordLogin") do |klass|
                      missing = %i[mode restricted? none? allowed? bypass? bypass_logins].reject { |m| klass.respond_to?(m) }
                      missing.empty? ? true : "Users::PasswordLogin lacks #{missing.join(', ')}"
                    end
                  }),
        Check.new(name: "sso_authorization_callbacks",
                  description: "OpenProject::OmniAuth::Authorization.authorize_user for the break-glass takeover guard",
                  probe: -> { require_class_method("OpenProject::OmniAuth::Authorization", :authorize_user) }),
        Check.new(name: "internal_login_route",
                  description: "/login/internal routes to account#internal_login (emergency admin sign-in page)",
                  probe: lambda {
                    route = recognize.call("/login/internal")
                    if route[:controller].to_s == "account" && route[:action].to_s == "internal_login"
                      true
                    else
                      "/login/internal routes to #{route[:controller]}##{route[:action]}"
                    end
                  })
      ]
    end

    # --- Source checks (rake task / CI) ----------------------------------------

    # `root` is the OpenProject checkout (Rails.root). Each check greps core
    # sources for a call this plugin relies on but cannot detect by reflection.
    # A check passes when one file matches all of its patterns.
    def source_checks(root)
      [
        source_check(root, "hook_login_button",
                     "core renders the view_account_login_auth_provider hook on the login page",
                     "app/**/*.{rb,erb}", /call_hook[\s(]*:view_account_login_auth_provider\b/),
        source_check(root, "hook_omniauth_user_authorized",
                     "core calls omniauth_user_authorized with auth_hash and controller",
                     "app/**/*.rb", /call_hook[\s(]*:omniauth_user_authorized\b.*auth_hash.*controller/),
        source_check(root, "hook_user_logged_in",
                     "core calls user_logged_in with the user, request and session",
                     "app/**/*.rb", /call_hook[\s(]*:user_logged_in\b/,
                     /\{[^}]*\buser:[^}]*\}/, /\{[^}]*\brequest:[^}]*\}/, /\{[^}]*\bsession:[^}]*\}/),
        source_check(root, "failed_password_login_status",
                     "AccountController answers a refused password login with 422 (logged as password_login_failed)",
                     "app/controllers/account_controller.rb",
                     /def password_authentication\b/, /flash_and_log_invalid_credentials[^\n]*\n\s*render status: :unprocessable_(?:content|entity)/),
        source_check(root, "session_omniauth_provider",
                     "core stores the provider name in session[:omniauth_provider]",
                     "app/**/*.rb", /session\[:omniauth_provider\]\s*=/),
        source_check(root, "group_membership_params",
                     "group services accept add_user_ids / remove_user_ids",
                     "app/services/groups/**/*.rb", /:add_user_ids\b/, /:remove_user_ids\b/),
        *frontend_checks(root)
      ]
    end

    # Production images may ship without frontend sources: only checked when present.
    def frontend_checks(root)
      return [] unless Dir.exist?(File.join(root.to_s, "frontend", "src"))

      [source_check(root, "stimulus_direct_login",
                    "core Stimulus controller omniauth-direct-login auto-submits the start page form",
                    "frontend/src/**/omniauth-direct-login.controller.ts", /\.(request)?[sS]ubmit\(/)]
    end

    # Translation keys used by the plugin's views (core keys, not shipped by the plugin).
    I18N_KEYS = %w[account.continue_with_provider account.omniauth_direct_login_redirecting
                   account.omniauth_direct_login_continue].freeze

    #   exists: ->(key) { I18n.exists?(key, :en) }
    def i18n_checks(exists:)
      [Check.new(name: "translations",
                 description: "core translations used by the login button and start page",
                 probe: lambda {
                   missing = I18N_KEYS.reject { |key| exists.call(key) }
                   missing.empty? ? true : "missing translation(s): #{missing.join(', ')}"
                 })]
    end

    def source_check(root, name, description, glob, *patterns)
      Check.new(name:, description:, probe: lambda {
        files = Dir.glob(File.join(root.to_s, glob))
        next "no files match #{glob} under #{root}" if files.empty?

        found = files.any? do |file|
          text = File.read(file, encoding: "UTF-8").scrub
          patterns.all? { |pattern| text.match?(pattern) }
        end
        found ? true : "no file in #{glob} matches #{patterns.map { |p| "/#{p.source}/" }.join(' and ')}"
      })
    end
  end
end
