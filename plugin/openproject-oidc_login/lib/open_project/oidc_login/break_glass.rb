# frozen_string_literal: true

module OpenProject::OidcLogin
  # Rails side of OidcLoginCore::PasswordLogin: SSO-only sign-in with an
  # emergency (break-glass) admin.
  #
  # Core OpenProject decides who may use a password (Users::PasswordLogin,
  # OPENPROJECT_PASSWORD__LOGIN and OPENPROJECT_PASSWORD__LOGIN__BYPASS__LOGINS).
  # This module only observes and guards it:
  #   * access log: password_login for each password sign-in and
  #     password_login_failed for each refused one, while password login is restricted
  #   * an SSO login that would take over a break-glass account by login is refused
  #   * warnings when no emergency admin is left (boot log and rake task)
  #
  # Everything is skipped when core has no Users::PasswordLogin (older or
  # future versions): SSO keeps working, `rake openproject_oidc_login:check`
  # reports it.
  module BreakGlass
    P = OidcLoginCore::PasswordLogin
    L = OidcLoginCore::AccessLog

    CORE_METHODS = %i[mode restricted? none? allowed? bypass? bypass_logins].freeze

    module_function

    def available?
      defined?(::Users::PasswordLogin) && CORE_METHODS.all? { |m| ::Users::PasswordLogin.respond_to?(m) }
    end

    def mode = available? ? ::Users::PasswordLogin.mode.to_s : P::ALL
    def restricted? = available? && ::Users::PasswordLogin.restricted?
    def bypass?(user) = available? && user.present? && ::Users::PasswordLogin.bypass?(user)

    # From config.to_prepare. Subscriptions and callbacks are registered once per
    # process and look this module up at call time, so code reloads are safe.
    def register!
      return unless available?

      if P.first_time?(:failed_attempts)
        ActiveSupport::Notifications.subscribe("process_action.action_controller") do |*, payload|
          ::OpenProject::OidcLogin::BreakGlass.failed_attempt(payload)
        end
      end

      if authorization_api? && P.first_time?(:sso_authorization)
        ::OpenProject::OmniAuth::Authorization.authorize_user(provider: OidcLoginCore::Config::SLUG) do |decision, auth_hash|
          ::OpenProject::OidcLogin::BreakGlass.authorize_sso(decision, auth_hash)
        end
      end

      report_at_boot
    rescue StandardError => e
      # Never stop the boot: SSO works without these extras.
      Rails.logger.error { "[oidc_login] break-glass setup failed: #{e.class}: #{e.message}" }
    end

    def authorization_api?
      defined?(::OpenProject::OmniAuth::Authorization) &&
        ::OpenProject::OmniAuth::Authorization.respond_to?(:authorize_user)
    end

    # --- Access log ----------------------------------------------------------

    # From Hooks::UserLoggedInHook, for sessions that did not come from SSO.
    def password_login(user:, request:)
      return unless restricted? && user

      L.event(:password_login, logger: Rails.logger, request: request&.env, provider: "password",
                               user_id: user.id, login: user.login,
                               admin: user.admin? || nil, break_glass: bypass?(user))
    rescue StandardError => e
      Rails.logger.error { "[oidc_login] password login log failed: #{e.class}: #{e.message}" }
    end

    def failed_attempt(payload)
      return unless P.failed_attempt?(payload) && restricted?
      # Right password, but core asks for a new one first (also 422). The sign-in
      # that follows the change is logged as password_login.
      return if password_change_prompt?(payload[:request])

      typed = P.attempted_login(payload)
      user = typed.empty? ? nil : User.not_builtin.find_by_login(typed)
      # The login only when it exists: a password typed in the login field must
      # not end up in the log.
      L.event(:password_login_failed, logger: Rails.logger, request: payload[:request]&.env, provider: "password",
                                      user_id: user&.id, login: user&.login,
                                      reason: user ? nil : "unknown login",
                                      locked: user&.locked? || nil,
                                      break_glass: user ? bypass?(user) : nil)
    rescue StandardError => e
      Rails.logger.error { "[oidc_login] failed password login log failed: #{e.class}: #{e.message}" }
    end

    # Core answers a correct password with 422 and the "change your password"
    # form when the password is forced to change or expired; it says so in the flash.
    def password_change_prompt?(request)
      message = request&.flash&.[](:error)
      return false if message.blank?

      [I18n.t(:notice_account_new_password_forced),
       I18n.t(:notice_account_password_expired, days: Setting.password_days_valid.to_i)].include?(message)
    end

    # --- SSO takeover guard --------------------------------------------------

    # OpenProject::OmniAuth::Authorization callback for oidc_login. Core links an
    # SSO identity to an existing user with the same login (remapping, on by
    # default): an IdP account called "admin" would then become the emergency
    # admin. Refuse that; an identity the admin linked on purpose still works.
    def authorize_sso(decision, auth_hash)
      return decision.approve unless restricted?

      login = auth_hash.dig("info", "login").presence || auth_hash.dig("info", "email").presence
      candidate = login && User.not_builtin.find_by_login(login)
      return decision.approve unless candidate

      linked = linked_user(auth_hash)
      if P.takeover?(candidate_bypassed: bypass?(candidate),
                     linked_to_candidate: linked == candidate,
                     linked_to_other: linked.present? && linked != candidate)
        L.note_denial(P::TAKEOVER_REASON)
        Rails.logger.warn { "[oidc_login] refused SSO login as #{login.inspect}: it is a break-glass account" }
        decision.reject(I18n.t("oidc_login.break_glass.sso_refused"))
      else
        decision.approve
      end
    rescue StandardError => e
      # Fail closed only for the case we guard; any bug here must not lock everyone out.
      Rails.logger.error { "[oidc_login] break-glass check failed: #{e.class}: #{e.message}" }
      decision.approve
    end

    def linked_user(auth_hash)
      uid = auth_hash.dig("info", "uid").presence || auth_hash["uid"]
      UserAuthProviderLink.with_identity_url("#{OidcLoginCore::Config::SLUG}:#{uid}")&.first&.principal
    end

    # --- Status ----------------------------------------------------------------

    # Active admins that can still sign in with a password.
    def emergency_admins
      return [] unless available?

      User.not_builtin.admin.active.select do |user|
        ::Users::PasswordLogin.allowed?(user) && (user.current_password.present? || user.ldap_auth_source_id.present?)
      end
    end

    def bypass_logins = available? ? Array(::Users::PasswordLogin.bypass_logins).map(&:to_s) : []

    def unknown_bypass_logins
      bypass_logins.reject { |login| User.not_builtin.find_by_login(login) }
    end

    def warnings
      return [] unless available?

      P.warnings(mode:, emergency_admins: emergency_admins.map(&:login),
                 bypass_logins:, unknown_bypass_logins:,
                 sso_available: OidcLoginCore::Config.enabled?)
    end

    # Lines for `rake openproject_oidc_login:check` (informational, never a failure).
    def report_lines
      return ["WARN core has no Users::PasswordLogin: password login settings are not checked"] unless available?

      lines = ["info password login: #{mode} (OPENPROJECT_PASSWORD__LOGIN)"]
      if restricted?
        lines << "info break-glass logins: #{bypass_logins.empty? ? 'none' : bypass_logins.join(', ')} " \
                 "(OPENPROJECT_PASSWORD__LOGIN__BYPASS__LOGINS)"
        lines << "info emergency admins: #{emergency_admins.map(&:login).join(', ').presence || 'none'}"
      end
      lines + warnings.map { |w| "WARN #{w}" }
    end

    # Once per process, and only when the database is there (not during asset
    # precompilation or before the first migration).
    def report_at_boot
      return unless P.first_time?(:boot_report)
      return unless ActiveRecord::Base.connection.data_source_exists?("users")

      warnings.each { |w| Rails.logger.warn { "[oidc_login] #{w}" } }
    rescue StandardError
      nil
    end
  end
end
