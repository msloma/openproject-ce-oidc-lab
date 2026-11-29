# frozen_string_literal: true

require "base64"
require "digest"
require "securerandom"

module OidcLoginCore
  # PKCE (RFC 7636) for the authorization code flow, method S256 only.
  #
  # The opf OIDC strategy bundled with OpenProject has no PKCE support, so the
  # plugin adds it in two places (see Strategy):
  #   * request phase: a fresh code_verifier goes into the session and its
  #     S256 code_challenge into the authorize URL (Strategy#authorize_options)
  #   * callback: the verifier is taken back out of the session and added to
  #     the token request by TokenRequest, an extension of the strategy's
  #     OpenIDConnect::Client. It hooks rack-oauth2's public
  #     Client#access_token!, not the opf strategy's private #access_token, so
  #     a refactoring of the opf gem cannot silently drop the verifier.
  #
  # Plain Ruby (no Rails) so it can be unit-tested: see test/pkce_test.rb.
  module Pkce
    METHOD = "S256"
    SESSION_KEY = "omniauth.pkce.code_verifier"

    module_function

    # 64 random bytes => 86 characters from the unreserved set [A-Za-z0-9-_],
    # within the 43..128 characters RFC 7636 allows.
    def generate_verifier
      SecureRandom.urlsafe_base64(64)
    end

    def challenge(verifier)
      Base64.urlsafe_encode64(Digest::SHA256.digest(verifier), padding: false)
    end

    # Extends an OpenIDConnect::Client (rack-oauth2 Client). rack-oauth2 merges
    # the options of #access_token! into the token request body.
    module TokenRequest
      attr_accessor :pkce_code_verifier

      def access_token!(*args, &block)
        return super if pkce_code_verifier.nil?

        options = args.last.is_a?(Hash) ? args.pop.dup : {}
        super(*args, options.merge(code_verifier: pkce_code_verifier), &block)
      end
    end
  end
end
