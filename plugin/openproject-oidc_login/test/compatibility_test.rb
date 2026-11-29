# frozen_string_literal: true

# Plain-Ruby unit tests for the compatibility check machinery (no Rails needed):
#   ruby -Ilib test/compatibility_test.rb
# The checks themselves run against real OpenProject in CI (rake openproject_oidc_login:check).
require "minitest/autorun"
require "logger"
require "stringio"
require "tmpdir"
require_relative "../lib/oidc_login_core/config"
require_relative "../lib/oidc_login_core/logout"

# Stand-ins for core classes, and for a plugin patch prepended to one of them.
module CompatFake
  class Controller
    def callback; end

    private

    def perform_post_logout(_prev_session, _prev_user); end
  end

  class ControllerWithoutLogout
    def callback; end
  end

  class ControllerWithChangedLogout
    private

    def perform_post_logout(_prev_session); end
  end
end

module OpenProject
  module OidcLogin
    module Patches
      module FakeLogoutPatch
        private

        def perform_post_logout(prev_session, prev_user) = super
      end
    end
  end
end
CompatFake::ControllerWithoutLogout.prepend(OpenProject::OidcLogin::Patches::FakeLogoutPatch)

class CompatibilityTest < Minitest::Test
  C = OidcLoginCore::Compatibility

  def setup = C.reset!
  def teardown = C.reset!

  def check(name, outcome)
    C::Check.new(name:, description: "#{name} description", probe: -> { outcome.respond_to?(:call) ? outcome.call : outcome })
  end

  def logger_io
    io = StringIO.new
    [Logger.new(io), io]
  end

  def base_env
    {
      "OIDC_LOGIN_ENABLED" => "true",
      "OIDC_LOGIN_ISSUER" => "https://idp.example.com",
      "OIDC_LOGIN_CLIENT_ID" => "openproject"
    }
  end

  # --- helpers ---

  def test_finds_private_core_methods_and_checks_arity
    assert_equal true, C.require_instance_method("CompatFake::Controller", :perform_post_logout, arity: 2)
    assert_equal true, C.require_instance_method("CompatFake::Controller", :callback, arity: 0)
  end

  def test_a_prepended_plugin_patch_does_not_count_as_core
    message = C.require_instance_method("CompatFake::ControllerWithoutLogout", :perform_post_logout, arity: 2)
    assert_match(/perform_post_logout is not defined by core/, message)
  end

  def test_reports_changed_signature
    message = C.require_instance_method("CompatFake::ControllerWithChangedLogout", :perform_post_logout, arity: 2)
    assert_match(/takes 1 argument\(s\), expected 2/, message)
  end

  def test_reports_missing_constants
    assert_equal "CompatFake::Gone is not defined", C.require_constant("CompatFake::Gone")
    assert_match(/CompatFake::Gone is not defined/, C.require_class_method("CompatFake::Gone", :x))
    assert_match(/\.nope is not defined/, C.require_class_method("CompatFake::Controller", :nope))
  end

  # --- running ---

  def test_run_turns_exceptions_and_non_true_values_into_failures
    results = C.run([check("good", true), check("message", "it moved"), check("nil", nil),
                     check("raises", -> { raise ArgumentError, "boom" })])

    assert_equal [true, false, false, false], results.map(&:ok)
    assert_equal ["it moved", "check returned nil", "ArgumentError: boom"], results.drop(1).map(&:detail)
    assert_equal %w[message nil raises], C.failures(results).map(&:name)
  end

  def test_runtime_checks_fail_cleanly_outside_openproject
    results = C.run(C.runtime_checks)
    refute_empty results
    assert results.none?(&:ok)
    assert(results.all? { |r| r.detail.is_a?(String) })
  end

  # --- modes ---

  def test_mode_defaults_to_disable
    assert_equal "disable", C.mode(env: {})
    assert_equal "disable", C.mode(env: { "OIDC_LOGIN_COMPATIBILITY_CHECK" => "bogus" })
    assert_equal "strict", C.mode(env: { "OIDC_LOGIN_COMPATIBILITY_CHECK" => " Strict " })
  end

  def test_enforce_is_quiet_when_everything_passes
    logger, io = logger_io
    assert_equal :ok, C.enforce!(C.run([check("good", true)]), logger:, env: {})
    assert_empty io.string
    refute C.blocked?
  end

  def test_disable_mode_switches_the_plugin_off
    logger, io = logger_io
    assert OidcLoginCore::Config.enabled?(env: base_env)

    assert_equal :disabled, C.enforce!(C.run([check("logout_hook_point", "gone")]), logger:, env: {})

    assert C.blocked?
    assert_equal "logout_hook_point", C.blocked_reason
    refute OidcLoginCore::Config.enabled?(env: base_env)
    assert OidcLoginCore::Config.configured?(env: base_env)
    assert_match(/logout_hook_point: gone/, io.string)
    assert_match(/DISABLED/, io.string)
  end

  def test_warn_mode_keeps_the_plugin_on
    logger, io = logger_io
    env = { "OIDC_LOGIN_COMPATIBILITY_CHECK" => "warn" }
    assert_equal :warned, C.enforce!(C.run([check("x", "gone")]), logger:, env:)
    refute C.blocked?
    assert_match(/keeping the plugin enabled/, io.string)
  end

  def test_strict_mode_raises
    logger, = logger_io
    env = { "OIDC_LOGIN_COMPATIBILITY_CHECK" => "strict" }
    error = assert_raises(C::Error) { C.enforce!(C.run([check("x", "gone")]), logger:, env:) }
    assert_match(/1 check\(s\) failed/, error.message)
  end

  def test_logout_falls_back_to_local_when_blocked
    C.block!("test")
    assert_nil OidcLoginCore::Logout.redirect_url(provider: "oidc_login", id_token: "t",
                                                  post_logout_redirect_uri: "https://op/",
                                                  discover: -> { "https://idp/logout" }, env: base_env)
  end

  # --- version ---

  def test_version_warning
    assert_nil C.version_warning("18.1.0")
    assert_match(/OpenProject 19.0.0 is not a tested version/, C.version_warning("19.0.0"))
  end

  # --- routes ---

  def test_route_check
    ok = C.run(C.route_checks(recognize: ->(_) { { controller: "omni_auth_login", action: "callback" } }))
    assert ok.all?(&:ok)

    moved = C.run(C.route_checks(recognize: ->(_) { { controller: "sso", action: "back" } }))
    assert_match(%r{routes to sso#back}, moved.first.detail)
  end

  # --- password login (rake only) ---

  def test_password_login_checks_outside_openproject
    results = C.run(C.password_login_checks(recognize: ->(_) { { controller: "account", action: "internal_login" } }))
                  .to_h { |r| [r.name, r] }
    assert results["internal_login_route"].ok
    assert_equal "Users::PasswordLogin is not defined", results["password_login_policy"].detail
    refute results["sso_authorization_callbacks"].ok
  end

  def test_password_login_checks_are_not_boot_checks
    names = C.password_login_checks(recognize: ->(_) { {} }).map(&:name)
    assert_empty names & C.runtime_checks.map(&:name),
                 "a core change here must not switch SSO off at boot"
  end

  def test_internal_login_route_moved
    moved = C.run(C.password_login_checks(recognize: ->(_) { { controller: "sessions", action: "new" } }))
             .find { |r| r.name == "internal_login_route" }
    assert_match(%r{routes to sessions#new}, moved.detail)
  end

  # --- source checks ---

  def test_source_checks_need_all_patterns_in_one_file
    Dir.mktmpdir do |root|
      write = lambda do |path, text|
        FileUtils.mkdir_p(File.dirname(File.join(root, path)))
        File.write(File.join(root, path), text)
      end
      write.call("app/helpers/omniauth_helper.rb", "html = call_hook :view_account_login_auth_provider\n")
      write.call("app/services/authentication/omniauth_service.rb",
                 "OpenProject::Hook.call_hook :omniauth_user_authorized, { auth_hash:, controller: }\n")
      write.call("app/services/users/login_service.rb",
                 "context = { user:, request:, session: }\nOpenProject::Hook.call_hook(:user_logged_in, context)\n")
      write.call("app/controllers/concerns/registration.rb", "session[:omniauth_provider] = auth_hash[:provider]\n")
      write.call("app/controllers/account_controller.rb",
                 "def password_authentication(username, password)\n" \
                 "        flash_and_log_invalid_credentials(sso_hint: true)\n" \
                 "        render status: :unprocessable_content\n")
      # add and remove in different files: must fail
      write.call("app/services/groups/a.rb", "params[:add_user_ids]\n")
      write.call("app/services/groups/b.rb", "params[:remove_user_ids]\n")

      results = C.run(C.source_checks(root)).to_h { |r| [r.name, r] }
      assert results.except("group_membership_params").values.all?(&:ok), results.values.map(&:to_s).join("\n")
      refute results["group_membership_params"].ok

      write.call("app/services/groups/b.rb", "params[:add_user_ids]\nparams[:remove_user_ids]\n")
      assert C.run(C.source_checks(root)).all?(&:ok)
    end
  end

  def test_failed_password_status_accepts_both_rack_names
    Dir.mktmpdir do |root|
      FileUtils.mkdir_p(File.join(root, "app/controllers"))
      check = -> { C.run(C.source_checks(root)).find { |r| r.name == "failed_password_login_status" } }
      %w[unprocessable_entity unprocessable_content].each do |name|
        File.write(File.join(root, "app/controllers/account_controller.rb"),
                   "def password_authentication(u, p)\n  flash_and_log_invalid_credentials\n  render status: :#{name}\n")
        assert check.call.ok, name
      end
      File.write(File.join(root, "app/controllers/account_controller.rb"),
                 "def password_authentication(u, p)\n  flash_and_log_invalid_credentials\n  redirect_to signin_path\n")
      refute check.call.ok
    end
  end

  def test_frontend_check_only_when_sources_exist
    Dir.mktmpdir do |root|
      refute(C.source_checks(root).any? { |c| c.name == "stimulus_direct_login" })

      dir = File.join(root, "frontend/src/stimulus/controllers/dynamic")
      FileUtils.mkdir_p(dir)
      File.write(File.join(dir, "omniauth-direct-login.controller.ts"), "this.element.requestSubmit();\n")
      check = C.source_checks(root).find { |c| c.name == "stimulus_direct_login" }
      assert C.run([check]).first.ok
    end
  end

  def test_i18n_check
    assert C.run(C.i18n_checks(exists: ->(_) { true })).first.ok
    result = C.run(C.i18n_checks(exists: ->(key) { !key.end_with?("_continue") })).first
    assert_equal "missing translation(s): account.omniauth_direct_login_continue", result.detail
  end

  def test_source_checks_report_an_empty_root
    Dir.mktmpdir do |root|
      assert_match(/no files match/, C.run(C.source_checks(root)).first.detail)
    end
  end
end
