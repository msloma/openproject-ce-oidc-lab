# frozen_string_literal: true

# Plain-Ruby unit tests for the extra id_token checks (no Rails needed):
#   ruby -Ilib test/id_token_checks_test.rb
require "minitest/autorun"
require_relative "../lib/oidc_login_core/id_token_checks"

class IdTokenChecksTest < Minitest::Test
  C = OidcLoginCore::IdTokenChecks
  NOW = Time.utc(2026, 12, 14, 12, 0, 0)

  def verify(claims) = C.verify!(claims, client_id: "openproject", now: NOW)

  def test_single_audience_without_azp_is_fine
    assert verify("aud" => "openproject", "iat" => NOW.to_i)
    assert verify(aud: ["openproject"])
  end

  def test_azp_must_be_this_client
    assert verify("aud" => %w[openproject api], "azp" => "openproject")
    error = assert_raises(C::InvalidIdToken) { verify("aud" => "openproject", "azp" => "other-app") }
    assert_match(/azp other-app is not this client/, error.message)
  end

  def test_several_audiences_need_azp
    error = assert_raises(C::InvalidIdToken) { verify("aud" => %w[other-app openproject]) }
    assert_match(/several audiences and no azp/, error.message)
    assert_raises(C::InvalidIdToken) { verify("aud" => %w[other-app openproject], "azp" => "") }
  end

  def test_iat_in_the_future_beyond_clock_skew
    assert verify("aud" => "openproject", "iat" => NOW.to_i + C::MAX_CLOCK_SKEW)
    error = assert_raises(C::InvalidIdToken) { verify("aud" => "openproject", "iat" => NOW.to_i + C::MAX_CLOCK_SKEW + 1) }
    assert_match(/issued in the future/, error.message)
  end
end
