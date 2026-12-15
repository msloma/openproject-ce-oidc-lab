# frozen_string_literal: true

# Plain-Ruby unit tests for the SSO rate limiter (no Rails needed):
#   ruby -Ilib test/rate_limit_test.rb
require "minitest/autorun"
require "logger"
require "stringio"
require_relative "../lib/oidc_login_core/config"
require_relative "../lib/oidc_login_core/access_log"
require_relative "../lib/oidc_login_core/rate_limit"

class RateLimitTest < Minitest::Test
  R = OidcLoginCore::RateLimit
  ENABLED = { "OIDC_LOGIN_ENABLED" => "true", "OIDC_LOGIN_ISSUER" => "https://idp.test", "OIDC_LOGIN_CLIENT_ID" => "op" }.freeze

  def setup
    @io = StringIO.new
    @now = Time.utc(2026, 12, 14, 12, 0, 0) # a multiple of 60 s
    @app_calls = 0
    @app = ->(_env) { (@app_calls += 1) && [200, {}, ["ok"]] }
  end

  def middleware(env = {}, store: R::MemoryStore.new)
    R::Middleware.new(@app, store:, logger: Logger.new(@io), env: ENABLED.merge(env), clock: -> { @now })
  end

  def request(mw, path, ip: "10.0.0.1")
    mw.call("PATH_INFO" => path, "REMOTE_ADDR" => ip, "REQUEST_METHOD" => "GET")
  end

  def test_parses_limits_and_falls_back_to_defaults
    assert_equal [5, 10], R.parse("5/10")
    assert_equal [5, 10], R.parse(" 5 / 10 ")
    assert_nil R.parse("5")
    assert_nil R.parse("0/10")
    assert_nil R.parse("abc")

    assert_equal 60, R.rule(:start, env: {}).limit
    assert_equal 60, R.rule(:callback, env: {}).period
    assert_equal 3, R.rule(:start, env: { "OIDC_LOGIN_RATE_LIMIT_START" => "3/30" }).limit
    assert_equal 60, R.rule(:start, env: { "OIDC_LOGIN_RATE_LIMIT_START" => "lots" }).limit
  end

  def test_buckets
    assert_equal "start", R.bucket_for("/oidc_login/start")
    assert_equal "start", R.bucket_for("/auth/oidc_login")
    assert_equal "start", R.bucket_for("/auth/oidc_login/")
    assert_equal "callback", R.bucket_for("/auth/oidc_login/callback")
    assert_equal "callback", R.bucket_for("/AUTH/oidc_login/callback")
    assert_nil R.bucket_for("/login")
    assert_nil R.bucket_for("/auth/other/callback")
    assert_nil R.bucket_for(nil)
  end

  def test_blocks_over_the_limit_with_retry_after
    mw = middleware({ "OIDC_LOGIN_RATE_LIMIT_START" => "3/60" })
    @now += 15
    3.times { assert_equal 200, request(mw, "/oidc_login/start").first }

    status, headers, body = request(mw, "/auth/oidc_login") # same bucket
    assert_equal 429, status
    assert_equal "45", headers["retry-after"]
    assert_match(/Try again in 45 seconds/, body.join)
    assert_equal 3, @app_calls
  end

  def test_buckets_and_ips_are_counted_separately
    mw = middleware({ "OIDC_LOGIN_RATE_LIMIT_START" => "1/60", "OIDC_LOGIN_RATE_LIMIT_CALLBACK" => "1/60" })
    assert_equal 200, request(mw, "/oidc_login/start").first
    assert_equal 200, request(mw, "/auth/oidc_login/callback").first
    assert_equal 200, request(mw, "/oidc_login/start", ip: "10.0.0.2").first
    assert_equal 429, request(mw, "/oidc_login/start").first
  end

  def test_counter_resets_in_the_next_window
    mw = middleware({ "OIDC_LOGIN_RATE_LIMIT_START" => "1/60" })
    assert_equal 200, request(mw, "/oidc_login/start").first
    assert_equal 429, request(mw, "/oidc_login/start").first
    @now += 60
    assert_equal 200, request(mw, "/oidc_login/start").first
  end

  def test_uses_the_client_ip_from_rails
    mw = middleware({ "OIDC_LOGIN_RATE_LIMIT_CALLBACK" => "1/60" })
    proxied = ->(ip) { { "PATH_INFO" => "/auth/oidc_login/callback", "REMOTE_ADDR" => "172.18.0.5", "action_dispatch.remote_ip" => ip } }
    assert_equal 200, mw.call(proxied.call("1.1.1.1")).first
    assert_equal 200, mw.call(proxied.call("2.2.2.2")).first
    assert_equal 429, mw.call(proxied.call("1.1.1.1")).first
  end

  def test_logs_one_event_per_window
    mw = middleware({ "OIDC_LOGIN_RATE_LIMIT_START" => "1/60" })
    4.times { request(mw, "/oidc_login/start") }
    lines = @io.string.lines.grep(/rate_limited/)
    assert_equal 1, lines.size
    entry = JSON.parse(lines.first.split(OidcLoginCore::AccessLog::TAG, 2).last)
    assert_equal "start", entry["phase"]
    assert_equal "10.0.0.1", entry["ip"]
    assert_match(/more than 1 requests in 60s/, entry["reason"])
    assert_match(/\AW, /, lines.first) # a warning
  end

  def test_other_paths_are_never_counted
    store = Minitest::Mock.new # any call to it would fail the test
    mw = middleware({ "OIDC_LOGIN_RATE_LIMIT_START" => "1/60" }, store:)
    5.times { assert_equal 200, request(mw, "/login").first }
    store.verify
  end

  def test_off_when_disabled_or_plugin_off
    off = middleware({ "OIDC_LOGIN_RATE_LIMIT" => "false", "OIDC_LOGIN_RATE_LIMIT_START" => "1/60" })
    plugin_off = middleware({ "OIDC_LOGIN_ENABLED" => "false", "OIDC_LOGIN_RATE_LIMIT_START" => "1/60" })
    3.times do
      assert_equal 200, request(off, "/oidc_login/start").first
      assert_equal 200, request(plugin_off, "/oidc_login/start").first
    end
  end

  def test_store_errors_let_the_request_through
    broken = Object.new
    def broken.increment(*, **) = raise("memcached down")
    mw = middleware({}, store: broken)
    assert_equal 200, request(mw, "/oidc_login/start").first
    assert_match(/rate limit check failed, request allowed: RuntimeError: memcached down/, @io.string)
  end

  def test_cache_store_adapter
    cache = Class.new do
      attr_reader :data

      def initialize = @data = {}
      def increment(key, amount, **) = @data.key?(key) ? @data[key] += amount : nil
      def write(key, value, **) = @data[key] = value
    end.new

    store = R::CacheStore.new(-> { cache })
    assert_equal 1, store.increment("k", expires_in: 60) # missing key: written
    assert_equal 2, store.increment("k", expires_in: 60)
  end

  def test_memory_store_expires_keys
    store = R::MemoryStore.new
    t = Time.utc(2026, 1, 1)
    assert_equal 1, store.increment("k", expires_in: 10, now: t)
    assert_equal 2, store.increment("k", expires_in: 10, now: t + 5)
    assert_equal 1, store.increment("k", expires_in: 10, now: t + 10)
  end
end
