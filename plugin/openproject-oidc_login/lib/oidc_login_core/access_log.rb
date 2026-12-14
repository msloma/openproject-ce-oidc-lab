# frozen_string_literal: true

require "json"
require "time"

module OidcLoginCore
  # SSO access log: one JSON line per event, in the OpenProject log, tagged
  # "[oidc_login.access]" so a log shipper can pick them out:
  #
  #   [oidc_login.access] {"event":"login_succeeded","user_id":5,"login":"alice",...}
  #
  # Events:
  #   login_succeeded  IdP login accepted and the OpenProject user authorized
  #   login_failed     error at the IdP or in the OIDC flow (state, CSRF, token, ...)
  #   login_denied     IdP login fine, but OpenProject refused the user
  #                    (locked, registration disabled, invalid attributes, ...)
  #   logout           session ended (idp: true when the IdP session is ended too)
  #   user_created     first SSO login created the OpenProject user (JIT)
  #   identity_linked  first SSO login linked the IdP identity to an existing
  #                    OpenProject user (same login or e-mail, invitation)
  #   groups_synced    managed group memberships changed during login
  #                    (added, removed, and created for groups made on the fly)
  #   password_login   password sign-in while password login is restricted
  #                    (OPENPROJECT_PASSWORD__LOGIN=none or except_sso), e.g. the
  #                    emergency admin. break_glass: true for bypass accounts
  #   password_login_failed  refused password sign-in while it is restricted
  #   rate_limited     too many requests to the SSO endpoints from one IP
  #                    (once per window, see RateLimit)
  #
  # Personal data is limited to what an access log needs: user id, login, external
  # id (sub/oid), IP address and user agent. No e-mail, no tokens, no claims.
  #
  # OIDC_LOGIN_ACCESS_LOG=false turns it off.
  #
  # Sinks: extra destinations for each event (the Rails side registers one that
  # stores events in the database for the admin page). A failing sink never
  # breaks the log line or the login.
  #
  # Plain Ruby (no Rails) so it can be unit-tested: see test/access_log_test.rb.
  module AccessLog
    TAG = "[oidc_login.access]"
    MAX_USER_AGENT = 256
    MAX_REASON = 300

    # rack env key set once a login outcome was logged for the request, so the
    # callback wrapper does not log it a second time.
    LOGGED_KEY = "oidc_login.access_logged"

    # rack env key: when the callback started (see Strategy#callback_phase).
    CALLBACK_STARTED_KEY = "oidc_login.callback_started_at"

    # Thread-local reason for a refusal decided inside core's callback (see
    # #note_denial), read back by the strategy when it logs login_denied.
    DENIAL_KEY = :oidc_login_denial_reason

    WARN_EVENTS = %w[login_failed login_denied password_login_failed rate_limited].freeze

    @sinks = {}

    module_function

    # name: replaces an existing sink with the same name (safe on code reload).
    def register_sink(name, callable)
      @sinks[name.to_s] = callable
    end

    def unregister_sink(name)
      @sinks.delete(name.to_s)
    end

    def clear_sinks!
      @sinks.clear
    end

    def sinks = @sinks.values

    def enabled?(env: ENV) = Config.flag("ACCESS_LOG", true, env:)

    # Writes one event. Returns the hash written (nil when disabled).
    def event(name, logger:, request: nil, env: ENV, now: Time.now, **fields)
      return unless enabled?(env:)

      entry = { event: name.to_s, at: now.utc.iso8601(3), provider: Config::SLUG }
              .merge(request_fields(request))
              .merge(fields)
              .then { |h| sanitize(h) }

      line = "#{TAG} #{JSON.generate(entry)}"
      warning?(entry) ? logger.warn(line) : logger.info(line)
      deliver(entry, logger)
      entry
    rescue StandardError => e
      # Logging must never break a login.
      logger.error("[oidc_login] access log failed: #{e.class}: #{e.message}")
      nil
    end

    # Failures, refusals and every break-glass (emergency) sign-in.
    def warning?(entry)
      WARN_EVENTS.include?(entry[:event].to_s) || entry[:break_glass] == true
    end

    def deliver(entry, logger)
      sinks.each do |sink|
        sink.call(entry)
      rescue StandardError => e
        logger.error("[oidc_login] access log sink failed: #{e.class}: #{e.message}")
      end
    end

    # From a Rack env (or anything responding to #[] with Rack keys).
    def request_fields(rack_env)
      return {} unless rack_env

      {
        ip: client_ip(rack_env),
        user_agent: rack_env["HTTP_USER_AGENT"],
        request_id: rack_env["action_dispatch.request_id"]
      }
    end

    # ActionDispatch's RemoteIp (respects trusted proxies), then Rack's.
    def client_ip(rack_env)
      remote_ip = rack_env["action_dispatch.remote_ip"]
      return remote_ip.to_s if remote_ip

      forwarded = rack_env["HTTP_X_FORWARDED_FOR"].to_s.split(",").first&.strip
      forwarded.nil? || forwarded.empty? ? rack_env["REMOTE_ADDR"] : forwarded
    end

    def sanitize(hash)
      hash.each_with_object({}) do |(key, value), out|
        next if value.nil? || (value.respond_to?(:empty?) && value.empty?)

        out[key] = case key
                   when :user_agent then truncate(value.to_s, MAX_USER_AGENT)
                   when :reason then truncate(value.to_s, MAX_REASON)
                   else value
                   end
      end
    end

    def truncate(text, max)
      text = text.gsub(/[[:cntrl:]]/, " ")
      text.length > max ? "#{text[0, max - 1]}…" : text
    end

    # An authorization callback runs inside core's callback controller and has no
    # Rack env, only the auth hash: it leaves the reason here for the strategy.
    def note_denial(reason)
      Thread.current[DENIAL_KEY] = reason.to_s
    end

    # Returns and clears the noted reason.
    def take_denial
      Thread.current[DENIAL_KEY].tap { Thread.current[DENIAL_KEY] = nil }
    end

    def logged?(rack_env) = rack_env && rack_env[LOGGED_KEY] ? true : false

    def mark_logged!(rack_env)
      rack_env[LOGGED_KEY] = true if rack_env
    end
  end
end
