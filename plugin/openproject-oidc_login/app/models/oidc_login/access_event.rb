# frozen_string_literal: true

module OidcLogin
  # One row per SSO access log event (see OidcLoginCore::AccessLog).
  class AccessEvent < ::ApplicationRecord
    self.table_name = "oidc_login_access_events"

    COLUMNS = %i[event user_id login uid ip user_agent reason request_id].freeze
    EVENTS = %w[login_succeeded login_failed login_denied logout user_created identity_linked
                groups_synced password_login password_login_failed rate_limited].freeze

    belongs_to :user, optional: true

    scope :newest_first, -> { order(created_at: :desc, id: :desc) }

    # Builds the attributes from an AccessLog entry: known fields become columns,
    # the rest (phase, idp, added, removed, admin, ...) goes into details.
    def self.attributes_from(entry)
      entry = entry.transform_keys(&:to_sym)
      columns = entry.slice(*COLUMNS)
      details = entry.except(*COLUMNS, :at, :provider)
      columns.merge(details:, created_at: entry[:at] ? Time.zone.parse(entry[:at].to_s) : Time.current)
    end

    def warning?
      OidcLoginCore::AccessLog::WARN_EVENTS.include?(event) || details.is_a?(Hash) && details["break_glass"] == true
    end
  end
end
