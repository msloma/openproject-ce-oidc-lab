# frozen_string_literal: true

module OidcLoginCore
  # id_token checks the bundled OIDC gem (openid_connect IdToken#verify!) does
  # not make. It already checks the signature (JWKS from discovery), iss, aud
  # (contains our client id), exp and nonce. On top of that, from OIDC Core
  # 3.1.3.7:
  #
  #   * azp: when present it must be our client id; when the token has more than
  #     one audience it must be present. Otherwise a token issued to another
  #     client, that also lists us as an audience, would be accepted.
  #   * iat: not in the future (beyond MAX_CLOCK_SKEW seconds).
  #
  # Called by Strategy#verify_id_token! after the gem's own checks. A failure
  # raises InvalidIdToken, which OmniAuth turns into a failed login
  # (login_failed in the access log).
  #
  # Plain Ruby (no Rails) so it can be unit-tested: see test/id_token_checks_test.rb.
  module IdTokenChecks
    class InvalidIdToken < StandardError; end

    MAX_CLOCK_SKEW = 60

    module_function

    # claims: hash with string or symbol keys (aud, azp, iat).
    def verify!(claims, client_id:, now: Time.now)
      claims = claims.to_h.transform_keys(&:to_s)
      audiences = Array(claims["aud"]).map(&:to_s)
      azp = claims["azp"]&.to_s

      if azp && !azp.empty?
        raise InvalidIdToken, "Invalid ID token: azp #{azp} is not this client" unless azp == client_id.to_s
      elsif audiences.size > 1
        raise InvalidIdToken, "Invalid ID token: several audiences and no azp"
      end

      iat = claims["iat"]
      if iat && iat.to_i > now.to_i + MAX_CLOCK_SKEW
        raise InvalidIdToken, "Invalid ID token: issued in the future (iat #{iat.to_i})"
      end

      true
    end
  end
end
