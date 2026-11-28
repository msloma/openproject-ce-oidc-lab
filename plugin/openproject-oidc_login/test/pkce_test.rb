# frozen_string_literal: true

# Plain-Ruby unit tests for PKCE (no Rails needed):
#   ruby -Ilib test/pkce_test.rb
require "minitest/autorun"
require_relative "../lib/oidc_login_core/config"
require_relative "../lib/oidc_login_core/pkce"

class PkceTest < Minitest::Test
  P = OidcLoginCore::Pkce

  # Stands in for rack-oauth2's Client#access_token!(*args): records its arguments.
  class FakeClient
    attr_reader :calls

    def access_token!(*args)
      (@calls ||= []) << args
      :token
    end
  end

  # Expected value computed independently with:
  #   printf %s "$verifier" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '='
  def test_s256_challenge_is_unpadded_base64url_sha256
    assert_equal "zFFRQkx94xPGjtMTBxH_XWVTUyyedJ4UYhkdXcr52CA",
                 P.challenge("dBjftJeZ4CVP-mJ0kZCMDUVEt2NdZDnKGQDBL8_cbyI")
  end

  def test_verifier_is_long_random_and_unreserved
    verifier = P.generate_verifier
    assert_match(/\A[A-Za-z0-9\-._~]{43,128}\z/, verifier)
    refute_equal verifier, P.generate_verifier
  end

  def test_token_request_adds_code_verifier_to_options
    client = FakeClient.new.extend(P::TokenRequest)
    client.pkce_code_verifier = "v123"

    assert_equal :token, client.access_token!(scope: nil, client_auth_method: :basic)
    assert_equal [[{ scope: nil, client_auth_method: :basic, code_verifier: "v123" }]], client.calls
  end

  def test_token_request_keeps_positional_client_auth_method
    client = FakeClient.new.extend(P::TokenRequest)
    client.pkce_code_verifier = "v123"

    client.access_token!(:post)
    assert_equal [[:post, { code_verifier: "v123" }]], client.calls
  end

  def test_token_request_without_verifier_is_untouched
    client = FakeClient.new.extend(P::TokenRequest)

    client.access_token!(client_auth_method: :basic)
    assert_equal [[{ client_auth_method: :basic }]], client.calls
  end

  def test_pkce_is_on_by_default
    assert OidcLoginCore::Config.pkce?(env: {})
    refute OidcLoginCore::Config.pkce?(env: { "OIDC_LOGIN_PKCE" => "false" })
  end
end
