#!/usr/bin/env bash
# End-to-end SSO test against the running lab (docker compose up -d), no browser needed:
#   1. login as alice through Keycloak, the way a browser does it (cookies, CSRF, redirects)
#   2. check the OpenProject session belongs to alice
#   3. check group sync: op-developers yes, other-team no
#   4. check logout redirects to Keycloak's end_session_endpoint (RP-initiated logout)
#
#   ./scripts/e2e-login.sh            # alice/alice
#   E2E_USER=bob E2E_PASSWORD=bob ./scripts/e2e-login.sh
set -euo pipefail

OP="${OP:-http://localhost:8080}"
KEYCLOAK="${KEYCLOAK:-http://keycloak.localhost:8081}"
USERNAME="${E2E_USER:-alice}"
PASSWORD="${E2E_PASSWORD:-alice}"
EXPECT_GROUP="${E2E_EXPECT_GROUP:-op-developers}"
REJECT_GROUP="${E2E_REJECT_GROUP:-other-team}"

work=$(mktemp -d)
trap '[ -n "${E2E_KEEP:-}" ] && echo "work dir: $work" || rm -rf "$work"' EXIT
jar="$work/cookies"

fail() { echo "FAIL: $*" >&2; exit 1; }

# curl without following redirects; prints the Location header (or nothing).
location() {
  curl -sS -o "$work/body" -D "$work/headers" -b "$jar" -c "$jar" "$@" >/dev/null
  tr -d '\r' < "$work/headers" | sed -n 's/^[Ll]ocation: //p' | tail -1
}

html_unescape() { sed -e 's/&amp;/\&/g' -e 's/&#x2F;/\//g' -e 's/&#47;/\//g'; }

echo "1) start page and CSRF token"
curl -fsS -b "$jar" -c "$jar" "$OP/oidc_login/start" -o "$work/start.html"
# The token of the start form itself: the page also has the header's /login form, and
# Rails' per-form CSRF tokens are bound to the form action.
token=$(sed -n '/id="oidc-login-start-form"/,/<\/form>/p' "$work/start.html" \
  | grep -o 'name="authenticity_token" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//')
[ -n "$token" ] || fail "no authenticity_token on $OP/oidc_login/start"

echo "2) request phase redirects to Keycloak"
auth_url=$(location -X POST --data-urlencode "authenticity_token=$token" "$OP/auth/oidc_login")
[[ "$auth_url" == "$KEYCLOAK"/* ]] || fail "expected a redirect to $KEYCLOAK, got '${auth_url:-none}'"

echo "3) Keycloak login form"
curl -fsS -D "$work/kc-headers" "$auth_url" -o "$work/kc.html"
# Keycloak marks its cookies Secure; browsers accept that on http://*.localhost, curl's
# cookie jar does not. Carry them by hand.
kc_cookies=$(tr -d '\r' < "$work/kc-headers" | sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' | paste -sd ';' - | sed 's/;/; /g')
[ -n "$kc_cookies" ] || fail "Keycloak set no cookies"
action=$(grep -o '<form[^>]*id="kc-form-login"[^>]*>' "$work/kc.html" | grep -o 'action="[^"]*"' | sed 's/action="//; s/"$//' | html_unescape)
[ -n "$action" ] || fail "Keycloak login form not found"

echo "4) submit credentials for $USERNAME"
callback=$(location -X POST -H "Cookie: $kc_cookies" --data-urlencode "username=$USERNAME" \
  --data-urlencode "password=$PASSWORD" --data-urlencode "credentialId=" "$action")
[[ "$callback" == "$OP/auth/oidc_login/callback"* ]] || fail "expected a redirect to the callback, got '${callback:-none}' (wrong password?)"

echo "5) callback logs in to OpenProject"
# Follow the redirects (core may pass through /two_factor_authentication/request).
after=$(curl -fsS -L -o /dev/null -w '%{url_effective}' -b "$jar" -c "$jar" "$callback")
[[ "$after" != *"/login"* && "$after" != *"/auth/failure"* ]] || fail "callback ended on '$after'"
echo "   landed on $after"

echo "6) session belongs to $USERNAME"
me=$(curl -fsS -b "$jar" -c "$jar" -H "X-Requested-With: XMLHttpRequest" "$OP/api/v3/users/me")
echo "$me" | grep -q "\"login\":\"$USERNAME\"" || fail "api/v3/users/me is not $USERNAME: ${me:0:200}"

echo "7) group sync"
groups=$(docker compose exec -T openproject bash -lc \
  "cd /app && bundle exec rails runner 'puts User.find_by!(login: %q($USERNAME)).groups.map(&:name).sort.join(%q(,))'" | tail -1)
echo "   groups: ${groups:-none}"
[[ ",$groups," == *",$EXPECT_GROUP,"* ]] || fail "$USERNAME is not in $EXPECT_GROUP"
[[ ",$groups," != *",$REJECT_GROUP,"* ]] || fail "$USERNAME was put in unmanaged group $REJECT_GROUP"

echo "8) logout ends the Keycloak session too"
logout=$(location "$OP/logout")
[[ "$logout" == "$KEYCLOAK"/*"/protocol/openid-connect/logout"* ]] || fail "logout redirected to '${logout:-none}', expected Keycloak end_session_endpoint"
[[ "$logout" == *"id_token_hint="* ]] || fail "logout redirect has no id_token_hint"

echo "OK - SSO login, group sync and RP-initiated logout work for $USERNAME"
