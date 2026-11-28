# frozen_string_literal: true

# SSO access log, browsable by admins (Administration > Authentication >
# SSO access log). Same events as the [oidc_login.access] log lines.
class CreateOidcLoginAccessEvents < ActiveRecord::Migration[7.1]
  def change
    create_table :oidc_login_access_events do |t|
      t.string :event, null: false, limit: 32
      t.bigint :user_id
      t.string :login
      t.string :uid
      t.string :ip, limit: 64
      t.string :user_agent, limit: 256
      t.string :reason, limit: 300
      t.string :request_id, limit: 64
      t.jsonb :details, null: false, default: {}
      t.datetime :created_at, null: false
    end

    add_index :oidc_login_access_events, :created_at
    add_index :oidc_login_access_events, %i[event created_at]
    add_index :oidc_login_access_events, %i[login created_at]
  end
end
