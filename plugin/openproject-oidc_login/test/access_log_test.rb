# frozen_string_literal: true

# Plain-Ruby unit tests for the SSO access log (no Rails needed):
#   ruby -Ilib test/access_log_test.rb
require "minitest/autorun"
require "logger"
require "stringio"
require_relative "../lib/oidc_login_core/config"
require_relative "../lib/oidc_login_core/access_log"

class AccessLogTest < Minitest::Test
  A = OidcLoginCore::AccessLog
  NOW = Time.utc(2026, 11, 28, 7, 30, 0)

  def setup
    @io = StringIO.new
    @logger = Logger.new(@io)
    @logger.formatter = ->(severity, _time, _prog, msg) { "#{severity} #{msg}\n" }
  end

  def rack_env(extra = {})
    { "REMOTE_ADDR" => "10.0.0.1", "HTTP_USER_AGENT" => "curl/8", "action_dispatch.request_id" => "req-1" }.merge(extra)
  end

  def logged_json
    line = @io.string.lines.last
    assert line.include?(A::TAG), line
    JSON.parse(line.split(A::TAG, 2).last)
  end

  def test_success_line_is_tagged_json_at_info
    A.event(:login_succeeded, logger: @logger, request: rack_env, env: {}, now: NOW,
                              user_id: 5, login: "alice", uid: "abc")

    assert @io.string.start_with?("INFO #{A::TAG} {")
    assert_equal({ "event" => "login_succeeded", "at" => "2026-11-28T07:30:00.000Z", "provider" => "oidc_login",
                   "ip" => "10.0.0.1", "user_agent" => "curl/8", "request_id" => "req-1",
                   "user_id" => 5, "login" => "alice", "uid" => "abc" }, logged_json)
  end

  def test_failures_and_denials_are_warnings
    A.event(:login_failed, logger: @logger, env: {}, reason: "csrf_detected")
    A.event(:login_denied, logger: @logger, env: {}, reason: "redirected to /login")
    assert_equal 2, @io.string.lines.count { |l| l.start_with?("WARN ") }
  end

  def test_nil_and_empty_fields_are_dropped
    A.event(:logout, logger: @logger, env: {}, now: NOW, user_id: 5, login: nil, added: [], idp: false)
    assert_equal %w[event at provider user_id idp], logged_json.keys
  end

  def test_prefers_rails_remote_ip_then_forwarded_for
    assert_equal "1.2.3.4", A.client_ip(rack_env("action_dispatch.remote_ip" => "1.2.3.4"))
    assert_equal "9.9.9.9", A.client_ip(rack_env("HTTP_X_FORWARDED_FOR" => "9.9.9.9, 10.0.0.2"))
    assert_equal "10.0.0.1", A.client_ip(rack_env)
  end

  def test_user_agent_and_reason_are_truncated_and_single_line
    A.event(:login_failed, logger: @logger, env: {}, request: rack_env("HTTP_USER_AGENT" => "x" * 1000),
                           reason: "bad\nline")
    entry = logged_json
    assert_equal A::MAX_USER_AGENT, entry["user_agent"].length
    assert_equal "bad line", entry["reason"]
    assert_equal 1, @io.string.lines.size
  end

  def test_can_be_turned_off
    assert_nil A.event(:login_succeeded, logger: @logger, env: { "OIDC_LOGIN_ACCESS_LOG" => "false" })
    assert_empty @io.string
  end

  def test_logging_errors_never_raise
    broken = Object.new
    def broken.info(_) = raise(IOError, "disk full")
    def broken.error(msg) = (@errors ||= []) << msg
    def broken.errors = @errors

    assert_nil A.event(:login_succeeded, logger: broken, env: {})
    assert_match(/access log failed: IOError/, broken.errors.first)
  end

  def test_sinks_receive_each_entry_and_failures_are_contained
    received = []
    A.register_sink("memory", ->(entry) { received << entry })
    A.register_sink("broken", ->(_) { raise "db down" })
    A.register_sink("memory", ->(entry) { received << entry }) # same name replaces

    entry = A.event(:logout, logger: @logger, env: {}, user_id: 5)

    assert_equal [entry], received
    assert_match(/access log sink failed: RuntimeError: db down/, @io.string)
    assert_includes @io.string, A::TAG # the log line was still written

    A.unregister_sink("broken")
    assert_equal 1, A.sinks.size
  ensure
    A.clear_sinks!
  end

  def test_logged_marker
    env = {}
    refute A.logged?(env)
    A.mark_logged!(env)
    assert A.logged?(env)
    refute A.logged?(nil)
    A.mark_logged!(nil) # no-op
  end
end
