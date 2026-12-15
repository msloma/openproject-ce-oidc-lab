#!/usr/bin/env bash
# Security tests of the SSO flow against the running lab (docker compose up -d), no browser
# needed. What the in-process suite (plugin test/callback_security_test.rb) cannot reach:
# Rails CSRF protection, Keycloak's handling of codes, the session cookie and the rate limit.
#
#   1. request phase: GET and POST without a valid CSRF token never reach Keycloak
#   2. callback without state, or with a forged state: 401, no token request
#   3. login CSRF: a callback URL opened in another browser session is refused
#   4. a real login as bob works; the same callback URL replayed afterwards is refused
#   5. the authorization code replayed into a new login (valid state): Keycloak refuses it
#   6. access log: refusals logged as login_failed; user_created on bob's first login
#   7. rate limit: /oidc_login/start answers 429 with Retry-After past the limit,
#      logged once as rate_limited. Waits for the window to end, so later tests are not blocked
#
#   ./scripts/e2e-security.sh                # bob/bob
#   E2E_USER=carol E2E_PASSWORD=carol ./scripts/e2e-security.sh
#   E2E_SKIP_RATE_LIMIT=1 ./scripts/e2e-security.sh
set -euo pipefail
cd "$(dirname "$0")/.."

OP="${OP:-https://localhost:8443}"
KEYCLOAK="${KEYCLOAK:-https://keycloak.localhost:8443}"
CA="${CA:-certs/lab-ca.crt}"
USERNAME="${E2E_USER:-bob}"
PASSWORD="${E2E_PASSWORD:-bob}"

work=$(mktemp -d)
trap '[ -n "${E2E_KEEP:-}" ] && echo "work dir: $work" || rm -rf "$work"' EXIT
BASE=(curl --cacert "$CA" --resolve keycloak.localhost:8443:127.0.0.1)

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "   ok: $*"; }

# jar_curl <jar> args...: curl with the cookie jar of one "browser"
jar_curl() { local jar="$work/$1"; shift; "${BASE[@]}" -b "$jar" -c "$jar" "$@"; }

# location <jar> args...: request without following redirects, prints "status location"
location() {
  local jar=$1; shift
  jar_curl "$jar" -sS -o "$work/body" -D "$work/headers" "$@" >/dev/null
  local status loc
  status=$(tr -d '\r' < "$work/headers" | sed -n 's/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' | tail -1)
  loc=$(tr -d '\r' < "$work/headers" | sed -n 's/^[Ll]ocation: //p' | tail -1)
  echo "$status $loc"
}

html_unescape() { sed -e 's/&amp;/\&/g' -e 's/&#x2F;/\//g' -e 's/&#47;/\//g'; }

csrf_token() { # <jar>: start page CSRF token
  jar_curl "$1" -fsS "$OP/oidc_login/start" -o "$work/start.html"
  sed -n '/id="oidc-login-start-form"/,/<\/form>/p' "$work/start.html" \
    | grep -o 'name="authenticity_token" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//'
}

start_login() { # <jar>: prints the Keycloak authorize URL
  local token
  token=$(csrf_token "$1")
  [ -n "$token" ] || fail "no authenticity_token on the start page"
  location "$1" -X POST --data-urlencode "authenticity_token=$token" "$OP/auth/oidc_login" | cut -d' ' -f2-
}

keycloak_login() { # <jar> <authorize URL>: prints the callback URL
  jar_curl "$1" -fsS "$2" -o "$work/kc.html"
  local action
  action=$(grep -o '<form[^>]*id="kc-form-login"[^>]*>' "$work/kc.html" | grep -o 'action="[^"]*"' \
    | sed 's/action="//; s/"$//' | html_unescape)
  [ -n "$action" ] || fail "Keycloak login form not found"
  location "$1" -X POST --data-urlencode "username=$USERNAME" --data-urlencode "password=$PASSWORD" \
    --data-urlencode "credentialId=" "$action" | cut -d' ' -f2-
}

logged_in_as() { # <jar>: prints the login of the OpenProject session, or nothing
  jar_curl "$1" -sS -H "X-Requested-With: XMLHttpRequest" "$OP/api/v3/users/me" \
    | grep -o '"login":"[^"]*"' | head -1 | sed 's/"login":"//; s/"$//' || true
}

rails() { docker compose exec -T openproject bash -lc "cd /app && bundle exec rails runner '$1'" 2>/dev/null | tail -1; }

started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
existed=$(rails "puts User.exists?(login: %q($USERNAME))")

echo "1) CSRF on the request phase"
read -r status loc < <(location a "$OP/auth/oidc_login")
[[ "$loc" != "$KEYCLOAK"* ]] || fail "GET /auth/oidc_login redirected to Keycloak"
pass "GET /auth/oidc_login: $status, not sent to Keycloak"
csrf_token a >/dev/null # session cookie, as a browser on the login page would have
read -r status loc < <(location a -X POST "$OP/auth/oidc_login")
[[ "$loc" != "$KEYCLOAK"* ]] || fail "POST without authenticity_token redirected to Keycloak"
pass "POST without token: $status ${loc:-}"
read -r status loc < <(location a -X POST --data-urlencode "authenticity_token=forged" "$OP/auth/oidc_login")
[[ "$loc" != "$KEYCLOAK"* ]] || fail "POST with a forged authenticity_token redirected to Keycloak"
pass "POST with forged token: $status ${loc:-}"

echo "2) callback state"
read -r status _ < <(location a "$OP/auth/oidc_login/callback?code=x")
[ "$status" = 401 ] || fail "callback without state answered $status, expected 401"
pass "no state: 401"
read -r status _ < <(location a "$OP/auth/oidc_login/callback?code=x&state=forged")
[ "$status" = 401 ] || fail "callback with forged state answered $status, expected 401"
pass "forged state: 401"

echo "3) login CSRF: callback opened in another browser session"
auth_url=$(start_login a)
[[ "$auth_url" == "$KEYCLOAK"/* ]] || fail "expected a redirect to Keycloak, got '${auth_url:-none}'"
callback=$(keycloak_login a "$auth_url")
[[ "$callback" == "$OP/auth/oidc_login/callback"* ]] || fail "no callback from Keycloak: '${callback:-none}' (wrong password?)"
read -r status _ < <(location b "$callback")
[ "$status" = 401 ] || fail "callback in a foreign session answered $status, expected 401"
[ -z "$(logged_in_as b)" ] || fail "the foreign session got logged in"
pass "foreign session: 401, not logged in"

echo "4) real login as $USERNAME, then the same callback replayed"
after=$(jar_curl a -fsS -L -o /dev/null -w '%{url_effective}' "$callback")
[ "$(logged_in_as a)" = "$USERNAME" ] || fail "login as $USERNAME failed (ended on $after)"
pass "logged in as $USERNAME"
read -r status _ < <(location a "$callback")
[ "$status" = 401 ] || fail "replayed callback answered $status, expected 401"
pass "replayed callback: 401"
old_code=$(echo "$callback" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')

echo "5) old authorization code replayed into a new login"
location a "$OP/logout" >/dev/null
auth_url=$(start_login a)
state=$(echo "$auth_url" | sed -n 's/.*[?&]state=\([^&]*\).*/\1/p')
[ -n "$state" ] && [ -n "$old_code" ] || fail "no state or code to replay"
read -r status loc < <(location a "$OP/auth/oidc_login/callback?state=$state&code=$old_code")
# OpenProject's failure handler sends the browser back to /login.
[[ "$status" = 302 && "$loc" == "$OP/login"* ]] || fail "replayed code answered $status ${loc:-}, expected a redirect to /login"
[ -z "$(logged_in_as a)" ] || fail "replayed code logged someone in"
pass "replayed code: refused, back to $loc (reason checked in the access log below)"

echo "6) access log"
sleep 1
access=$(docker compose logs --no-log-prefix --since "$started" openproject 2>/dev/null | grep -F '[oidc_login.access]' || true)
echo "$access" | grep -q '"event":"login_failed".*"reason":"invalid_state"' || fail "forged state not logged"
echo "$access" | grep -q '"event":"login_failed".*"phase":"request","reason":"[^"]*InvalidAuthenticityToken' || fail "CSRF failure not logged"
echo "$access" | grep -q '"event":"login_failed".*"reason":"invalid_credentials' || fail "replayed code not logged"
echo "$access" | grep -q "\"event\":\"login_succeeded\".*\"login\":\"$USERNAME\"" || fail "no login_succeeded for $USERNAME"
if [ "$existed" = "false" ]; then
  echo "$access" | grep -q "\"event\":\"user_created\".*\"login\":\"$USERNAME\"" || fail "first login of $USERNAME: no user_created"
  pass "user_created for $USERNAME (first login)"
else
  echo "$access" | grep -q "\"event\":\"user_created\".*\"login\":\"$USERNAME\"" && fail "user_created logged for existing user $USERNAME"
  pass "$USERNAME existed already: no user_created"
fi
pass "$(echo "$access" | wc -l | tr -d ' ') access log line(s)"

if [ -n "${E2E_SKIP_RATE_LIMIT:-}" ]; then
  echo "OK - SSO security tests passed (rate limit skipped)"; exit 0
fi

echo "7) rate limit on /oidc_login/start"
limit=$(docker compose exec -T openproject printenv OIDC_LOGIN_RATE_LIMIT_START 2>/dev/null | cut -d/ -f1 || true)
limit=${limit:-60}
rl_started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
got429=""
for i in $(seq 1 $((limit + 5))); do
  code=$("${BASE[@]}" -sS -o /dev/null -D "$work/rl-headers" -w '%{http_code}' "$OP/oidc_login/start")
  if [ "$code" = 429 ]; then got429=$i; break; fi
done
[ -n "$got429" ] || fail "no 429 after $((limit + 5)) requests (limit $limit)"
retry=$(tr -d '\r' < "$work/rl-headers" | sed -n 's/^[Rr]etry-[Aa]fter: //p')
[ -n "$retry" ] || fail "429 without Retry-After"
pass "429 after $((got429 - 1)) requests, Retry-After: $retry"
sleep 1
rl=$(docker compose logs --no-log-prefix --since "$rl_started" openproject 2>/dev/null | grep -cF '"event":"rate_limited"' || true)
[ "$rl" = 1 ] || fail "expected one rate_limited log line, got $rl"
pass "logged once as rate_limited"
echo "   waiting ${retry}s for the window to end"
sleep "$((retry + 1))"
[ "$("${BASE[@]}" -sS -o /dev/null -w '%{http_code}' "$OP/oidc_login/start")" = 200 ] || fail "still limited after Retry-After"
pass "allowed again after Retry-After"

echo "OK - SSO security tests passed"
