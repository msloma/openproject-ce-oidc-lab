# frozen_string_literal: true

module OidcLoginCore
  # Plain-Ruby side of the "password login off, emergency admin kept" setup.
  #
  # Turning password login off is a core OpenProject feature, also in CE, set
  # by environment variables (the admin page for it is Enterprise-only):
  #
  #   OPENPROJECT_PASSWORD__LOGIN=none                 all | except_sso | none
  #   OPENPROJECT_PASSWORD__LOGIN__BYPASS__LOGINS=admin  break-glass accounts
  #
  # The plugin does not change that behaviour. It adds what core lacks
  # (see OpenProject::OidcLogin::BreakGlass for the Rails side):
  #   * access log events for password sign-ins and failed attempts while
  #     password login is restricted, so every emergency login is visible
  #   * a refusal when an SSO login would take over a break-glass account
  #   * warnings at boot and in `rake openproject_oidc_login:check` when no
  #     emergency admin can sign in
  #
  # Unit-tested with plain Ruby: see test/password_login_test.rb.
  module PasswordLogin
    ALL = "all"
    RESTRICTED_MODES = %w[except_sso none].freeze

    # Rejection reason recorded in the access log (login_denied).
    TAKEOVER_REASON = "break_glass_account"

    @registered = {}

    module_function

    # True the first time it is called with `key` in this process. Lives here,
    # outside Zeitwerk, so a code reload does not subscribe a second time.
    def first_time?(key)
      return false if @registered[key]

      @registered[key] = true
    end

    def restricted_mode?(mode) = RESTRICTED_MODES.include?(mode.to_s)

    # A failed password sign-in, from a "process_action.action_controller"
    # notification payload. The password form (on /login and /login/internal)
    # always posts to AccountController#login, and core answers a refused
    # login with 422 (wrong password, locked or blocked account, inactive user).
    def failed_attempt?(payload)
      payload[:controller].to_s == "AccountController" &&
        payload[:action].to_s == "login" &&
        payload[:method].to_s.upcase == "POST" &&
        payload[:status].to_i == 422
    end

    # The login typed in the form (params are already filtered by Rails, the
    # password never gets here).
    def attempted_login(payload)
      params = payload[:params] || {}
      value = params["username"] || params[:username]
      value.to_s.strip[0, 256]
    end

    # Takeover: core would attach this SSO identity to an existing account,
    # matched by login (Setting oauth_allow_remapping_of_existing_users, on by
    # default), and that account is a break-glass one. An identity already
    # linked to the account is fine: the admin chose to link it.
    #   candidate_bypassed: the account with the SSO login is a break-glass account
    #   linked_to_candidate: the SSO identity is already linked to that account
    #   linked_to_other: the SSO identity is linked to another account (core uses that one)
    def takeover?(candidate_bypassed:, linked_to_candidate:, linked_to_other:)
      candidate_bypassed && !linked_to_candidate && !linked_to_other
    end

    # Messages for the boot log and the rake task. Empty when all is well.
    #   mode:             Setting.password_login (all, except_sso, none)
    #   emergency_admins: logins of active admins that can still sign in with a password
    #   bypass_logins:    OPENPROJECT_PASSWORD__LOGIN__BYPASS__LOGINS
    #   unknown_bypass_logins: bypass logins that match no user
    #   sso_available:    the plugin is enabled (configured and not blocked by the
    #                     compatibility check)
    def warnings(mode:, emergency_admins:, bypass_logins: [], unknown_bypass_logins: [], sso_available: true)
      return [] unless restricted_mode?(mode)

      list = []
      if emergency_admins.empty?
        list << "password login is '#{mode}' and no active admin can sign in with a password: " \
                "if the identity provider is down, nobody can administer OpenProject. " \
                "Set OPENPROJECT_PASSWORD__LOGIN__BYPASS__LOGINS to a local admin account."
      end
      unless unknown_bypass_logins.empty?
        list << "OPENPROJECT_PASSWORD__LOGIN__BYPASS__LOGINS lists unknown login(s): #{unknown_bypass_logins.join(', ')}"
      end
      if mode.to_s == "none" && !sso_available
        list << "password login is 'none' and SSO is not available: only break-glass accounts " \
                "(#{bypass_logins.empty? ? 'none configured' : bypass_logins.join(', ')}) can sign in"
      end
      list
    end
  end
end
