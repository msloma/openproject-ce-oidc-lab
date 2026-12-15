# frozen_string_literal: true

module OpenProject::OidcLogin
  # Keeps the user's memberships of *managed* groups (name starts with
  # OIDC_LOGIN_GROUP_PREFIX) in line with the IdP groups claim.
  # Groups without the prefix are never modified.
  class GroupSync
    attr_reader :user, :claim_values

    def initialize(user:, claim_values:)
      @user = user
      @claim_values = claim_values
    end

    # Returns { added: [names], removed: [names], created: [names] } of the
    # changes that succeeded (created: groups made on the fly, also in added),
    # or nil when nothing is managed.
    def call
      prefix = OidcLoginCore::Config.group_prefix
      return if prefix.blank? # refuse to manage *all* groups

      wanted = OidcLoginCore::Config.managed_group_names(claim_values)
      current = user.groups.where("lastname LIKE ?", "#{Group.sanitize_sql_like(prefix)}%").to_a
      changes = { added: [], removed: [], created: [] }

      (wanted - current.map(&:name)).each do |name|
        group = Group.find_by(lastname: name) || create_group(name)&.tap { changes[:created] << name }
        changes[:added] << name if group && update(group, add_user_ids: [user.id])
      end

      current.reject { |group| wanted.include?(group.name) }.each do |group|
        changes[:removed] << group.name if update(group, remove_user_ids: [user.id])
      end

      changes
    end

    private

    def create_group(name)
      return unless OidcLoginCore::Config.group_create?

      call = Groups::CreateService.new(user: User.system).call(name:)
      log_failure("create group #{name}", call) unless call.success?
      call.result if call.success?
    end

    def update(group, params)
      call = Groups::UpdateService.new(user: User.system, model: group).call(params)
      log_failure("update group #{group.name} #{params.inspect}", call) unless call.success?
      call.success?
    end

    def log_failure(action, call)
      Rails.logger.warn { "[oidc_login] could not #{action}: #{call.message}" }
    end
  end
end
