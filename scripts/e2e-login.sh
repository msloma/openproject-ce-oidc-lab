#!/usr/bin/env bash
# End-to-end SSO test against the running lab (docker compose up -d), no browser needed:
#   1. login as alice through Keycloak, the way a browser does it (cookies, CSRF, redirects),
#      with PKCE S256 (the lab's Keycloak client requires it)
#   2. check the OpenProject session belongs to alice
#   3. check group sync: op-developers yes, other-team no
#   4. check logout redirects to Keycloak's end_session_endpoint (RP-initiated logout)
#   5. check the access log lines (success, logout, forged callback = failure) and the
#      rows stored for the admin page
#
#   HTTPS lab: trusts certs/lab-ca.crt.
#
#   ./scripts/e2e-login.sh            # alice/alice
#   E2E_USER=bob E2E_PASSWORD=bob ./scripts/e2e-login.sh
set -euo pipefail
cd "$(dirname "$0")/.."

OP="${OP:-https://localhost:8443}"
KEYCLOAK="${KEYCLOAK:-https://keycloak.localhost:8443}"
CA="${CA:-certs/lab-ca.crt}"
USERNAME="${E2E_USER:-alice}"
PASSWORD="${E2E_PASSWORD:-alice}"
EXPECT_GROUP="${E2E_EXPECT_GROUP-op-developers}" # empty: no group expected
REJECT_GROUP="${E2E_REJECT_GROUP:-other-team}"

work=$(mktemp -d)
trap '[ -n "${E2E_KEEP:-}" ] && echo "work dir: $work" || rm -rf "$work"' EXIT
jar="$work/cookies"
# Lab CA; keycloak.localhost may not resolve on the host: pin it to the proxy.
CURL=(curl --cacert "$CA" --resolve keycloak.localhost:8443:127.0.0.1 -b "$jar" -c "$jar")

fail() { echo "FAIL: $*" >&2; exit 1; }

# curl without following redirects; prints the Location header (or nothing).
location() {
  "${CURL[@]}" -sS -o "$work/body" -D "$work/headers" "$@" >/dev/null
  tr -d '\r' < "$work/headers" | sed -n 's/^[Ll]ocation: //p' | tail -1
}

html_unescape() { sed -e 's/&amp;/\&/g' -e 's/&#x2F;/\//g' -e 's/&#47;/\//g'; }

started=$(date -u +%Y-%m-%dT%H:%M:%SZ)

echo "1) start page and CSRF token"
"${CURL[@]}" -fsS "$OP/oidc_login/start" -o "$work/start.html"
# The token of the start form itself: the page also has the header's /login form, and
# Rails' per-form CSRF tokens are bound to the form action.
token=$(sed -n '/id="oidc-login-start-form"/,/<\/form>/p' "$work/start.html" \
  | grep -o 'name="authenticity_token" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//')
[ -n "$token" ] || fail "no authenticity_token on $OP/oidc_login/start"

echo "2) request phase redirects to Keycloak"
auth_url=$(location -X POST --data-urlencode "authenticity_token=$token" "$OP/auth/oidc_login")
[[ "$auth_url" == "$KEYCLOAK"/* ]] || fail "expected a redirect to $KEYCLOAK, got '${auth_url:-none}'"
[[ "$auth_url" == *"code_challenge_method=S256"* && "$auth_url" == *"code_challenge="* ]] \
  || fail "authorize URL has no PKCE S256 code_challenge: $auth_url"

echo "2b) Keycloak enforces PKCE: the same request without code_challenge is refused"
no_pkce=$(echo "$auth_url" | sed -E 's/[?&]code_challenge(_method)?=[^&]*//g; s/^([^?]*)&/\1?/')
refused=$(location "$no_pkce")
[[ "$refused" == *"error=invalid_request"* ]] || fail "Keycloak accepted an authorize request without PKCE (got '${refused:-no redirect}')"

echo "3) Keycloak login form"
"${CURL[@]}" -fsS "$auth_url" -o "$work/kc.html"
action=$(grep -o '<form[^>]*id="kc-form-login"[^>]*>' "$work/kc.html" | grep -o 'action="[^"]*"' | sed 's/action="//; s/"$//' | html_unescape)
[ -n "$action" ] || fail "Keycloak login form not found"

echo "4) submit credentials for $USERNAME"
callback=$(location -X POST --data-urlencode "username=$USERNAME" \
  --data-urlencode "password=$PASSWORD" --data-urlencode "credentialId=" "$action")
[[ "$callback" == "$OP/auth/oidc_login/callback"* ]] || fail "expected a redirect to the callback, got '${callback:-none}' (wrong password?)"

echo "5) callback logs in to OpenProject"
# Follow the redirects (core may pass through /two_factor_authentication/request).
after=$("${CURL[@]}" -fsS -L -o /dev/null -w '%{url_effective}' "$callback")
[[ "$after" != *"/login"* && "$after" != *"/auth/failure"* ]] || fail "callback ended on '$after'"
echo "   landed on $after"

echo "6) session belongs to $USERNAME"
me=$("${CURL[@]}" -fsS -H "X-Requested-With: XMLHttpRequest" "$OP/api/v3/users/me")
echo "$me" | grep -q "\"login\":\"$USERNAME\"" || fail "api/v3/users/me is not $USERNAME: ${me:0:200}"

echo "7) group sync"
groups=$(docker compose exec -T openproject bash -lc \
  "cd /app && bundle exec rails runner 'puts User.find_by!(login: %q($USERNAME)).groups.map(&:name).sort.join(%q(,))'" | tail -1)
echo "   groups: ${groups:-none}"
[ -z "$EXPECT_GROUP" ] || [[ ",$groups," == *",$EXPECT_GROUP,"* ]] || fail "$USERNAME is not in $EXPECT_GROUP"
[[ ",$groups," != *",$REJECT_GROUP,"* ]] || fail "$USERNAME was put in unmanaged group $REJECT_GROUP"

echo "8) logout ends the Keycloak session too"
logout=$(location "$OP/logout")
[[ "$logout" == "$KEYCLOAK"/*"/protocol/openid-connect/logout"* ]] || fail "logout redirected to '${logout:-none}', expected Keycloak end_session_endpoint"
[[ "$logout" == *"id_token_hint="* ]] || fail "logout redirect has no id_token_hint"

echo "9) access log: success and logout logged, forged callback logged as failure"
forged=$("${CURL[@]}" -sS -o /dev/null -w '%{http_code}' "$OP/auth/oidc_login/callback?code=x&state=forged")
[ "$forged" = "401" ] || fail "forged callback answered $forged, expected 401"
sleep 1
access=$(docker compose logs --no-log-prefix --since "$started" openproject 2>/dev/null | grep -F '[oidc_login.access]' || true)
echo "$access" | grep -q "\"event\":\"login_succeeded\".*\"login\":\"$USERNAME\"" || fail "no login_succeeded line for $USERNAME"
echo "$access" | grep -q "\"event\":\"logout\".*\"login\":\"$USERNAME\".*\"idp\":true" || fail "no logout line for $USERNAME"
echo "$access" | grep -q '"event":"login_failed".*"reason":"invalid_state"' || fail "forged callback not logged as login_failed"
echo "   $(echo "$access" | wc -l | tr -d ' ') access log line(s)"

echo "10) access events stored for the admin page"
stored=$(docker compose exec -T openproject bash -lc \
  "cd /app && bundle exec rails runner 'puts OidcLogin::AccessEvent.where(login: %q($USERNAME), created_at: Time.zone.parse(%q($started))..).distinct.pluck(:event).sort.join(%q(,))'" 2>/dev/null | tail -1)
echo "   stored: ${stored:-none}"
[[ ",$stored," == *",login_succeeded,"* && ",$stored," == *",logout,"* ]] || fail "access events for $USERNAME not stored in the database"

echo "OK - SSO login with PKCE, group sync, RP-initiated logout and access log work for $USERNAME"
