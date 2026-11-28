# frozen_string_literal: true

module OpenProject::OidcLogin
  # AccessLog sink that stores each event in oidc_login_access_events for the
  # admin page, and prunes rows older than the retention period.
  #
  #   OIDC_LOGIN_ACCESS_LOG_DB=false           log lines only, no table writes
  #   OIDC_LOGIN_ACCESS_LOG_RETENTION_DAYS=90  0 keeps everything
  module AccessEventSink
    NAME = "database"
    PRUNE_EVERY = 1.hour

    module_function

    def register!
      if enabled?
        OidcLoginCore::AccessLog.register_sink(NAME, method(:call))
      else
        OidcLoginCore::AccessLog.unregister_sink(NAME)
      end
    end

    def enabled? = OidcLoginCore::Config.flag("ACCESS_LOG_DB", true)

    def retention_days
      Integer(OidcLoginCore::Config.fetch("ACCESS_LOG_RETENTION_DAYS", "90"))
    rescue ArgumentError
      90
    end

    def call(entry)
      OidcLogin::AccessEvent.create!(OidcLogin::AccessEvent.attributes_from(entry))
      prune
    end

    # At most once per PRUNE_EVERY per process.
    def prune(now: Time.current)
      days = retention_days
      return if days <= 0
      return if @pruned_at && @pruned_at > now - PRUNE_EVERY

      @pruned_at = now
      OidcLogin::AccessEvent.where(created_at: ...(now - days.days)).delete_all
    end
  end
end
