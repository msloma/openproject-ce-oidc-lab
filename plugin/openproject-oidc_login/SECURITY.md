# Security of the login flow

What protects the SSO login, how it is tested, and the results of the last run.
Scope: the plugin's endpoints (`/oidc_login/start`, `/auth/oidc_login`, `/auth/oidc_login/callback`),
the id_token checks and the audit trail. Password login and the emergency admin are covered in the
lab README.

## Protections

| Threat | Protection | Where |
|---|---|---|
| Login started by another site (CSRF on the request phase) | `/auth/oidc_login` accepts only POST with a Rails CSRF token (`omniauth-rails_csrf_protection`, bundled with OpenProject) | core + OmniAuth |
| Forged or missing `state`, login CSRF (a callback URL opened in someone else's browser) | `state` is random, kept in the session, used once; a mismatch answers 401 before any token request | opf strategy |
| Replayed callback | the `state` is removed from the session on first use | opf strategy |
| Replayed authorization code | the IdP accepts a code once; PKCE binds it to the session's `code_verifier` | IdP + plugin (PKCE S256) |
| Replayed id_token (from another login) | `nonce` kept in the session, must match | opf strategy |
| Tampered id_token, unsigned (`alg: none`), signed with another key, HS256 signed with the public key | signature checked against the IdP's JWKS from discovery | `openid_connect` / `json-jwt` gems |
| Token from another issuer, for another client, expired | `iss`, `aud`, `exp` checked | `openid_connect` gem |
| Token issued to another client that also lists ours as audience | `azp` must be our client id; several audiences require `azp` | plugin (`IdTokenChecks`) |
| Token issued in the future (clock attack, broken IdP clock) | `iat` at most 60 s ahead | plugin (`IdTokenChecks`) |
| Floods of login starts or callbacks (session churn, token requests to the IdP) | per-IP rate limit, 429 with `Retry-After` | plugin (`RateLimit`) |
| SSO takeover of the emergency admin | refused, see the lab README | plugin (`BreakGlass`) |

Every refusal ends in OpenProject's login page (or a plain 401 for a bad `state`), never in an
error page, and writes a `login_failed` line (`rate_limited` for the rate limit) to the access log.

## Rate limiting

| Variable | Default | Notes |
|---|---|---|
| `OIDC_LOGIN_RATE_LIMIT` | `true` | `false` turns it off |
| `OIDC_LOGIN_RATE_LIMIT_START` | `60/60` | requests / seconds per client IP on `/oidc_login/start` and `/auth/oidc_login` |
| `OIDC_LOGIN_RATE_LIMIT_CALLBACK` | `60/60` | same for `/auth/oidc_login/callback` |

- A browser login is two start requests and one callback, so the default allows about 30 logins a
  minute from one address. Raise it if many users sit behind one NAT or proxy address.
- The client IP is Rails' `remote_ip`. Behind a reverse proxy that is not on a private network,
  add it to OpenProject's trusted proxies, or every user shares the proxy's address.
- Counters live in `Rails.cache`. With memcached (the Docker all-in-one image runs one) they are
  shared by all web workers; with a per-process cache each worker counts on its own.
- If the cache fails, requests are let through and an error is logged: the rate limit never takes
  SSO down.
- This is a guard against floods, not against password guessing: passwords are entered at the
  IdP, so brute-force protection is the IdP's job (Keycloak *Brute Force Detection*, Entra smart
  lockout).

## Audit log

The access log (lab README, plugin README) records, for SSO: `login_succeeded`, `login_failed`,
`login_denied`, `logout`, `user_created` (first login created the user), `identity_linked` (first
login linked the IdP identity to an existing user, by login or e-mail or invitation),
`groups_synced` (`added`, `removed`, `created`) and `rate_limited`.

## Tests

| Suite | Runs | Covers |
|---|---|---|
| `test/callback_security_test.rb` | in the OpenProject container, against the gems it bundles (CI, `scripts/upgrade-check.sh`); locally with the gems installed | state, nonce, replay, signature, `alg: none`, HS256 key confusion, issuer, audience, `azp`, `exp`, `iat`, IdP errors, missing code |
| `test/id_token_checks_test.rb`, `test/rate_limit_test.rb` | plain Ruby, unit job | the plugin's own checks and rate limiter |
| `scripts/e2e-security.sh` | against the lab (Keycloak), CI | CSRF on the request phase, forged state, login CSRF, replayed callback, replayed code at Keycloak, JIT audit event, rate limit |

The in-process suite runs on the gems of each OpenProject version in CI (`18` and nightly `dev`),
so a gem update that stops refusing a bad token fails the build.

## Results

Last run: 2026-12-14, OpenProject 18 image, Keycloak 26.4, plugin `main` + MSL-60 changes.

| Test | Result |
|---|---|
| valid callback logs in | pass |
| missing `state`, forged `state` | refused, 401, no token request |
| callback opened in another browser session (login CSRF) | refused, 401, foreign session not logged in |
| same callback replayed after a successful login | refused, 401 |
| authorization code replayed into a new login with a valid `state` | refused by Keycloak (`invalid_grant: Code not valid`), back to `/login` |
| id_token with an old `nonce`, without `nonce` | refused (`Nonce does not match`) |
| wrong `iss` | refused (`Issuer does not match`) |
| wrong `aud` | refused (`Audience does not match`) |
| expired (`exp` in the past) | refused (`Expired token`) |
| payload changed after signing | refused (signature) |
| signed with another key (same or unknown `kid`) | refused |
| unsigned (`alg: none`) | refused |
| HS256 signed with the IdP's public key | refused |
| not a JWT | refused |
| several audiences without `azp`, `azp` of another client | **accepted before this change**, now refused (`IdTokenChecks`) |
| `iat` one hour in the future | **accepted before this change**, now refused (`IdTokenChecks`) |
| IdP error (`error=access_denied`), missing `code` | refused, no token request |
| `GET /auth/oidc_login` | 404, never sent to the IdP |
| `POST /auth/oidc_login` without or with a forged CSRF token | refused, back to `/login`, logged |
| more than the limit on `/oidc_login/start` | 429 with `Retry-After`, one `rate_limited` line, allowed again after the window |
| first SSO login of a new user | `user_created` logged; not logged for an existing user |
| first SSO login of a user that already existed in OpenProject (same login) | `identity_linked` logged |
| first login with a new managed group | `groups_synced` with `created` |

Notes:

- The gem's own token errors (`OpenIDConnect::ResponseObject::IdToken::InvalidToken` and
  `JSON::JWT` errors) are not in the opf strategy's rescue list. They are turned into a failed
  login by OmniAuth's generic phase error handling (OmniAuth 2.1+). The in-process suite would
  catch a change there.
- The gem checks `exp` without clock skew allowance: a server whose clock runs ahead of the IdP's
  rejects fresh tokens. Keep NTP on.
