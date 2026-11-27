# frozen_string_literal: true

# Plain-Ruby unit tests for RP-initiated logout (no Rails needed):
#   ruby -Ilib test/logout_test.rb
require "minitest/autorun"
require "uri"
require_relative "../lib/oidc_login_core/config"
require_relative "../lib/oidc_login_core/logout"

class LogoutTest < Minitest::Test
  L = OidcLoginCore::Logout
  ENDPOINT = "http://keycloak.localhost:8081/realms/openproject/protocol/openid-connect/logout"
  BACK = "http://localhost:8080/"

  def base_env
    {
      "OIDC_LOGIN_ENABLED" => "true",
      "OIDC_LOGIN_ISSUER" => "http://keycloak.localhost:8081/realms/openproject",
      "OIDC_LOGIN_CLIENT_ID" => "openproject",
      "OIDC_LOGIN_CLIENT_SECRET" => "secret"
    }
  end

  def redirect(env: base_env, provider: "oidc_login", id_token: "header.payload.sig", discover: -> { ENDPOINT })
    L.redirect_url(provider:, id_token:, post_logout_redirect_uri: BACK, discover:, env:)
  end

  def query(url)
    URI.decode_www_form(URI.parse(url).query).to_h
  end

  def test_redirects_to_discovered_end_session_endpoint
    url = redirect
    assert url.start_with?("#{ENDPOINT}?")
    assert_equal({ "id_token_hint" => "header.payload.sig", "client_id" => "openproject",
                   "post_logout_redirect_uri" => BACK }, query(url))
  end

  def test_falls_back_to_local_logout_without_end_session_endpoint
    assert_nil redirect(discover: -> {})
    assert_nil redirect(discover: -> { "  " })
  end

  def test_local_logout_for_other_providers_and_password_logins
    called = false
    assert_nil redirect(provider: "openid_connect", discover: -> { called = true; ENDPOINT })
    assert_nil redirect(provider: nil)
    refute called, "discovery must not run for sessions that did not come from the plugin"
  end

  def test_local_logout_when_disabled
    assert_nil redirect(env: base_env.merge("OIDC_LOGIN_LOGOUT_AT_IDP" => "false"))
    assert_nil redirect(env: base_env.merge("OIDC_LOGIN_ENABLED" => "false"))
  end

  def test_logout_at_idp_defaults_to_on
    assert OidcLoginCore::Config.logout_at_idp?(env: {})
  end

  def test_end_session_endpoint_override_skips_discovery
    env = base_env.merge("OIDC_LOGIN_END_SESSION_ENDPOINT" => "https://idp.example.com/logout")
    url = redirect(env:, discover: -> { flunk "discovery should not be called" })
    assert url.start_with?("https://idp.example.com/logout?")
  end

  def test_missing_id_token_still_sends_client_id
    url = redirect(id_token: nil)
    assert_equal({ "client_id" => "openproject", "post_logout_redirect_uri" => BACK }, query(url))
  end

  def test_keeps_existing_query_params_and_replaces_logout_params
    url = L.end_session_url(endpoint: "https://login.example.com/logout?p=b2c_1&client_id=old",
                            id_token: "t", client_id: "new", post_logout_redirect_uri: BACK)
    assert_equal [%w[p b2c_1], %w[id_token_hint t], %w[client_id new], ["post_logout_redirect_uri", BACK]],
                 URI.decode_www_form(URI.parse(url).query)
  end

  def test_encodes_redirect_uri
    url = L.end_session_url(endpoint: ENDPOINT, id_token: nil, client_id: "openproject",
                            post_logout_redirect_uri: "http://localhost:8080/?a=1&b=2")
    assert_includes url, "post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A8080%2F%3Fa%3D1%26b%3D2"
  end

  def test_rejects_non_http_endpoints
    assert_nil L.end_session_url(endpoint: "javascript:alert(1)", id_token: "t", client_id: "c",
                                 post_logout_redirect_uri: BACK)
    assert_nil L.end_session_url(endpoint: "not a url", id_token: "t", client_id: "c",
                                 post_logout_redirect_uri: BACK)
  end
end
