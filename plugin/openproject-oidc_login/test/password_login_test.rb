# frozen_string_literal: true

# Plain-Ruby unit tests for the password-login-off / emergency admin helpers:
#   ruby -Ilib test/password_login_test.rb
require "minitest/autorun"
require "logger"
require "stringio"
require_relative "../lib/oidc_login_core/config"
require_relative "../lib/oidc_login_core/access_log"
require_relative "../lib/oidc_login_core/password_login"

class PasswordLoginTest < Minitest::Test
  P = OidcLoginCore::PasswordLogin
  A = OidcLoginCore::AccessLog

  def payload(extra = {})
    { controller: "AccountController", action: "login", method: "POST", status: 422,
      params: { "username" => " admin ", "password" => "[FILTERED]" } }.merge(extra)
  end

  def test_restricted_modes
    assert P.restricted_mode?("none")
    assert P.restricted_mode?(:except_sso)
    refute P.restricted_mode?("all")
    refute P.restricted_mode?(nil)
  end

  def test_failed_attempt_is_a_refused_post_to_account_login
    assert P.failed_attempt?(payload)
    refute P.failed_attempt?(payload(status: 302)), "successful login redirects"
    refute P.failed_attempt?(payload(status: 200)), "password change form"
    refute P.failed_attempt?(payload(method: "GET"))
    refute P.failed_attempt?(payload(action: "internal_login")), "GET page, the form posts to #login"
    refute P.failed_attempt?(payload(controller: "OmniAuthLoginController"))
  end

  def test_attempted_login_is_stripped_and_bounded
    assert_equal "admin", P.attempted_login(payload)
    assert_equal "bob", P.attempted_login(payload(params: { username: "bob" }))
    assert_equal "", P.attempted_login(payload(params: nil))
    assert_equal 256, P.attempted_login(payload(params: { "username" => "x" * 1000 })).length
  end

  def test_takeover_only_for_an_unlinked_break_glass_account
    assert P.takeover?(candidate_bypassed: true, linked_to_candidate: false, linked_to_other: false)
    refute P.takeover?(candidate_bypassed: true, linked_to_candidate: true, linked_to_other: false),
           "identity already linked to the account on purpose"
    refute P.takeover?(candidate_bypassed: true, linked_to_candidate: false, linked_to_other: true),
           "core logs in the linked user, not the break-glass one"
    refute P.takeover?(candidate_bypassed: false, linked_to_candidate: false, linked_to_other: false),
           "regular account: core's remapping applies"
  end

  def test_no_warnings_when_password_login_is_open
    assert_empty P.warnings(mode: "all", emergency_admins: [], sso_available: false)
  end

  def test_no_warnings_with_an_emergency_admin
    assert_empty P.warnings(mode: "none", emergency_admins: ["admin"], bypass_logins: ["admin"])
  end

  def test_warns_without_an_emergency_admin
    warnings = P.warnings(mode: "none", emergency_admins: [], bypass_logins: [])
    assert_equal 1, warnings.size
    assert_match(/no active admin can sign in with a password/, warnings.first)
  end

  def test_warns_on_unknown_bypass_logins
    warnings = P.warnings(mode: "except_sso", emergency_admins: ["admin"], bypass_logins: %w[admin ghost],
                          unknown_bypass_logins: ["ghost"])
    assert_equal ["OPENPROJECT_PASSWORD__LOGIN__BYPASS__LOGINS lists unknown login(s): ghost"], warnings
  end

  def test_warns_when_sso_is_down_and_password_login_is_none
    warnings = P.warnings(mode: "none", emergency_admins: ["admin"], bypass_logins: ["admin"], sso_available: false)
    assert_equal 1, warnings.size
    assert_match(/only break-glass accounts \(admin\) can sign in/, warnings.first)
    assert_empty P.warnings(mode: "except_sso", emergency_admins: ["admin"], sso_available: false),
                 "except_sso: every local account keeps its password"
  end

  def test_first_time_is_once_per_key
    assert P.first_time?(:test_key)
    refute P.first_time?(:test_key)
    assert P.first_time?(:other_test_key)
  end

  def test_break_glass_sign_in_is_logged_as_a_warning
    io = StringIO.new
    logger = Logger.new(io)
    logger.formatter = ->(severity, _time, _prog, msg) { "#{severity} #{msg}\n" }

    A.event(:password_login, logger:, env: {}, provider: "password", login: "admin", break_glass: true)
    A.event(:password_login, logger:, env: {}, provider: "password", login: "local", break_glass: false)
    A.event(:password_login_failed, logger:, env: {}, provider: "password", reason: "unknown login")

    lines = io.string.lines
    assert lines[0].start_with?("WARN #{A::TAG}"), lines[0]
    assert_includes lines[0], '"provider":"password"'
    assert_includes lines[0], '"break_glass":true'
    assert lines[1].start_with?("INFO #{A::TAG}"), lines[1]
    assert_includes lines[1], '"break_glass":false'
    assert lines[2].start_with?("WARN #{A::TAG}"), lines[2]
  end

  def test_denial_reason_is_taken_once
    A.note_denial(P::TAKEOVER_REASON)
    assert_equal "break_glass_account", A.take_denial
    assert_nil A.take_denial
  end
end
