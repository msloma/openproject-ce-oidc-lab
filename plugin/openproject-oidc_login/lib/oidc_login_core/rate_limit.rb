# frozen_string_literal: true

require_relative "config"
require_relative "access_log"

module OidcLoginCore
  # Per-IP rate limiting of the SSO endpoints, as a Rack middleware mounted just
  # before the plugin's OmniAuth middleware.
  #
  #   start     GET  /oidc_login/start, POST /auth/oidc_login
  #             each request creates a session with state, nonce and PKCE verifier
  #             and redirects to the IdP
  #   callback  GET/POST /auth/oidc_login/callback
  #             a valid callback costs a token request (and a JWKS fetch) at the IdP
  #
  # A client over the limit gets 429 with Retry-After, and one rate_limited access
  # log event per IP, bucket and window. Fixed windows: the counter key holds the
  # window number and expires with it.
  #
  #   OIDC_LOGIN_RATE_LIMIT=true            false turns it off
  #   OIDC_LOGIN_RATE_LIMIT_START=60/60     requests / seconds, per client IP
  #   OIDC_LOGIN_RATE_LIMIT_CALLBACK=60/60
  #
  # The defaults leave room for an office behind one NAT address (a login is two
  # start requests and one callback). The counters live in Rails.cache, the cache
  # OpenProject already uses (memcached when OPENPROJECT_CACHE__MEMCACHE__SERVER is
  # set, shared by all web workers; otherwise per server). A cache error lets the
  # request through: rate limiting must never take SSO down.
  #
  # Plain Ruby (no Rails) so it can be unit-tested: see test/rate_limit_test.rb.
  module RateLimit
    Rule = Struct.new(:bucket, :limit, :period, keyword_init: true)

    DEFAULTS = { "start" => "60/60", "callback" => "60/60" }.freeze
    KEY_PREFIX = "oidc_login/rate_limit"

    module_function

    def enabled?(env: ENV) = Config.flag("RATE_LIMIT", true, env:)

    # "60/60" => limit 60 per 60 seconds. Invalid values fall back to the default.
    def rule(bucket, env: ENV)
      bucket = bucket.to_s
      parsed = parse(Config.fetch("RATE_LIMIT_#{bucket.upcase}", nil, env:)) || parse(DEFAULTS.fetch(bucket))
      Rule.new(bucket:, limit: parsed[0], period: parsed[1])
    end

    def parse(value)
      match = /\A\s*(\d+)\s*\/\s*(\d+)\s*\z/.match(value.to_s)
      return unless match

      limit, period = match.captures.map(&:to_i)
      [limit, period] if limit.positive? && period.positive?
    end

    # Bucket for a request path (without the relative URL root), or nil.
    def bucket_for(path)
      path = path.to_s.downcase.chomp("/")
      case path
      when "/oidc_login/start", "/auth/#{Config::SLUG}" then "start"
      when "/auth/#{Config::SLUG}/callback" then "callback"
      end
    end

    # Thread-safe in-process counters, used by the unit tests and as the
    # fallback store when no Rails.cache is available.
    class MemoryStore
      def initialize
        @counts = {}
        @mutex = Mutex.new
      end

      def increment(key, expires_in:, now: Time.now)
        @mutex.synchronize do
          @counts.delete_if { |_, (_, expires_at)| expires_at <= now }
          count, expires_at = @counts[key]
          @counts[key] = [count.to_i + 1, expires_at || now + expires_in]
          @counts[key][0]
        end
      end
    end

    # ActiveSupport cache adapter. #increment initialises a missing key to the
    # amount on every store that ships with Rails 7.1+; the write is a fallback
    # for stores that return nil instead.
    class CacheStore
      # cache: an ActiveSupport::Cache::Store, or a callable returning one
      # (Rails.cache, looked up on each request).
      def initialize(cache)
        @cache = cache
      end

      def increment(key, expires_in:, **)
        cache = @cache.respond_to?(:call) ? @cache.call : @cache
        cache.increment(key, 1, expires_in:) || (cache.write(key, 1, expires_in:) && 1)
      end
    end

    class Middleware
      # store:  responds to #increment(key, expires_in:) => Integer
      # logger: a Logger, or a callable returning one (Rails.logger is not set yet
      #         while the middleware stack is built)
      def initialize(app, store:, logger:, env: ENV, clock: -> { Time.now })
        @app = app
        @store = store
        @logger = logger
        @env = env
        @clock = clock
      end

      def call(rack_env)
        bucket = RateLimit.enabled?(env: @env) && Config.enabled?(env: @env) && RateLimit.bucket_for(rack_env["PATH_INFO"])
        return @app.call(rack_env) unless bucket

        verdict = check(bucket, rack_env)
        verdict ? too_many_requests(verdict) : @app.call(rack_env)
      end

      private

      # nil when allowed, otherwise { retry_after: seconds }.
      def check(bucket, rack_env)
        rule = RateLimit.rule(bucket, env: @env)
        now = @clock.call.to_i
        window = now / rule.period
        ip = AccessLog.client_ip(rack_env).to_s
        count = @store.increment("#{KEY_PREFIX}/#{bucket}/#{ip}/#{window}", expires_in: rule.period)
        return if count.nil? || count <= rule.limit

        log_once(rule, rack_env, count)
        { retry_after: ((window + 1) * rule.period) - now }
      rescue StandardError => e
        logger.error("[oidc_login] rate limit check failed, request allowed: #{e.class}: #{e.message}")
        nil
      end

      # Once per IP, bucket and window: the first request over the limit.
      def log_once(rule, rack_env, count)
        return unless count == rule.limit + 1

        AccessLog.event(:rate_limited, logger:, request: rack_env, env: @env,
                                       reason: "#{rule.bucket}: more than #{rule.limit} requests in #{rule.period}s",
                                       phase: rule.bucket)
      end

      def too_many_requests(verdict)
        [429,
         { "content-type" => "text/plain; charset=utf-8", "retry-after" => verdict[:retry_after].to_s,
           "cache-control" => "no-store" },
         ["Too many sign-in attempts from this address. Try again in #{verdict[:retry_after]} seconds.\n"]]
      end

      def logger = @logger.respond_to?(:call) ? @logger.call : @logger
    end
  end
end
