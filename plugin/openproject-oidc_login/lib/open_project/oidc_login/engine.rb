# frozen_string_literal: true

require "open_project/plugins"

module OpenProject::OidcLogin
  class Engine < ::Rails::Engine
    engine_name :openproject_oidc_login

    include OpenProject::Plugins::ActsAsOpEngine

    register "openproject-oidc_login",
             author_url: "https://github.com/msloma/openproject-ce-oidc-lab",
             bundled: false do
      menu :admin_menu,
           :oidc_login_access_events,
           { controller: "/oidc_login/access_events", action: :index },
           if: Proc.new { User.current.admin? },
           parent: :authentication,
           caption: ->(*) { I18n.t("oidc_login.access_events.menu") }
    end

    # lib/oidc_login_core is loaded with require_relative by the gem entry point and
    # is needed while the middleware stack is built: keep it out of Zeitwerk
    # (ActsAsOpEngine adds lib/ to eager_load_paths). Engine initializers run before
    # the main autoloader is set up (Finisher :setup_main_autoloader). No `before:`
    # here: it would also move the earlier register_plugin initializer ahead of the
    # point where Redmine::Plugin is available.
    initializer "openproject_oidc_login.ignore_core" do
      # lib/tasks holds rake files only.
      Rails.autoloaders.main.ignore(File.expand_path("../../oidc_login_core", __dir__),
                                    File.expand_path("../../tasks", __dir__))
    end

    # NOTE: we deliberately do NOT use OpenProject::Plugins::AuthPlugin.
    # Its provider registry (AuthPlugin.providers) is filtered by
    # EnterpriseToken.allows_to?(:sso_auth_providers), so any provider registered
    # there is ignored in the Community Edition. We mount our own OmniAuth
    # middleware instead and reuse the core callback (/auth/:provider/callback).
    initializer "openproject_oidc_login.middleware" do |app|
      if OidcLoginCore::Config.configured?
        if OidcLoginCore::Config.allow_http?
          # DEV ONLY: allow OIDC discovery over plain http (e.g. local Keycloak).
          require "swd"
          SWD.url_builder = URI::HTTP
        end

        # Per-IP limits on /oidc_login/start, /auth/oidc_login and the callback
        # (OIDC_LOGIN_RATE_LIMIT*), checked before OmniAuth does any work.
        app.config.middleware.use OidcLoginCore::RateLimit::Middleware,
                                  store: OidcLoginCore::RateLimit::CacheStore.new(-> { Rails.cache }),
                                  logger: -> { Rails.logger }

        app.config.middleware.use ::OmniAuth::Builder do
          provider OidcLoginCore::Strategy, OidcLoginCore::Config.strategy_options
        end
      else
        Rails.logger.info { "[oidc_login] disabled (set OIDC_LOGIN_ENABLED, _ISSUER, _CLIENT_ID)" }
      end
    end

    config.to_prepare do
      # Before the patches are applied: a prepended patch would otherwise hide
      # a core method that no longer exists.
      ::OpenProject::OidcLogin::CompatibilityCheck.boot!
      next if OidcLoginCore::Compatibility.blocked?

      # Store access log events for the admin page (unless OIDC_LOGIN_ACCESS_LOG_DB=false).
      ::OpenProject::OidcLogin::AccessEventSink.register!

      # Password login off with an emergency admin (core OPENPROJECT_PASSWORD__LOGIN):
      # access log events, SSO takeover guard, boot warnings.
      ::OpenProject::OidcLogin::BreakGlass.register!

      # Loading the listener classes registers them with OpenProject::Hook.
      ::OpenProject::OidcLogin::Hooks::LoginButtonHook
      ::OpenProject::OidcLogin::Hooks::UserAuthorizedHook
      ::OpenProject::OidcLogin::Hooks::UserLoggedInHook

      # RP-initiated logout (no-op unless the plugin is enabled and the session
      # came from it, see OidcLoginCore::Logout.redirect_url).
      ::AccountController.prepend(::OpenProject::OidcLogin::Patches::AccountControllerPatch) unless
        ::AccountController <= ::OpenProject::OidcLogin::Patches::AccountControllerPatch
      ::Users::LoginService.prepend(::OpenProject::OidcLogin::Patches::LoginServicePatch) unless
        ::Users::LoginService <= ::OpenProject::OidcLogin::Patches::LoginServicePatch
    end
  end
end
