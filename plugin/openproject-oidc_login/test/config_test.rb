# frozen_string_literal: true

# Plain-Ruby unit tests for the configuration/mapping logic (no Rails needed):
#   ruby -Ilib test/config_test.rb
require "minitest/autorun"
require_relative "../lib/oidc_login_core/config"

class ConfigTest < Minitest::Test
  C = OidcLoginCore::Config

  def base_env
    {
      "OIDC_LOGIN_ENABLED" => "true",
      "OIDC_LOGIN_ISSUER" => "http://keycloak.localhost:8081/realms/openproject",
      "OIDC_LOGIN_CLIENT_ID" => "openproject",
      "OIDC_LOGIN_CLIENT_SECRET" => "secret"
    }
  end

  def test_enabled_requires_flag_issuer_and_client
    assert C.enabled?(env: base_env)
    refute C.enabled?(env: base_env.merge("OIDC_LOGIN_ENABLED" => "false"))
    refute C.enabled?(env: base_env.merge("OIDC_LOGIN_ISSUER" => " "))
    refute C.enabled?(env: {})
  end

  def test_defaults
    assert_equal "sub", C.uid_claim(env: {})
    assert_equal %i[openid email profile], C.scope(env: {})
    assert_equal "op-", C.group_prefix(env: {})
    assert C.group_create?(env: {})
    refute C.group_sync?(env: {})
  end

  def test_strategy_options_from_issuer
    opts = C.strategy_options(env: base_env)
    assert_equal "oidc_login", opts[:name]
    assert opts[:discovery]
    assert_equal :basic, opts[:client_auth_method]
    assert_equal({ identifier: "openproject", secret: "secret", scheme: "http",
                   host: "keycloak.localhost", port: 8081 }, opts[:client_options])
  end

  def test_form_action_origins
    env = base_env.merge("OIDC_LOGIN_ADDITIONAL_FORM_ACTION_URLS" => "https://idp.example.com/x https://idp.example.com:8443/")
    assert_equal ["http://keycloak.localhost:8081", "https://idp.example.com", "https://idp.example.com:8443"],
                 C.form_action_origins(env:)
  end

  def test_entra_origin_has_no_default_port
    env = base_env.merge("OIDC_LOGIN_ISSUER" => "https://login.microsoftonline.com/tid/v2.0")
    assert_equal ["https://login.microsoftonline.com"], C.form_action_origins(env:)
  end

  def test_managed_group_names_keycloak
    names = C.managed_group_names(["/op-developers", "other-team", "op-managers", "op-managers"], env: {})
    assert_equal %w[op-developers op-managers], names
  end

  def test_managed_group_names_entra_guid_map
    env = { "OIDC_LOGIN_GROUP_MAP" => '{"11111111-aaaa":"op-developers","22222222-bbbb":"finance"}' }
    names = C.managed_group_names(%w[11111111-aaaa 22222222-bbbb 33333333-cccc], env:)
    assert_equal %w[op-developers], names
  end

  def test_blank_prefix_falls_back_to_default
    env = { "OIDC_LOGIN_GROUP_PREFIX" => "" }
    # empty value falls back to the default "op-"
    assert_equal %w[op-x], C.managed_group_names(%w[op-x y], env:)
  end

  def test_invalid_group_map_is_ignored
    env = { "OIDC_LOGIN_GROUP_MAP" => "{not json" }
    assert_output(nil, /not valid JSON/) { assert_equal({}, C.group_map(env:)) }
  end
end
