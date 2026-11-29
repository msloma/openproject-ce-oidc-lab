#!/usr/bin/env bash
# End-to-end test of "password login off, emergency admin kept" against the running lab
# (docker compose up -d, which sets OPENPROJECT_PASSWORD__LOGIN=none), no browser needed:
#   1. the login page has no password form, /login/internal has one
#   2. a regular local user with a valid password is refused (logged: password_login_failed)
#   3. the break-glass admin signs in with a password (logged: password_login, break_glass);
#      a forced password change is not logged as a failure
#   4. an SSO login cannot take over the break-glass account
#
# Test accounts: e2e-local (regular) and e2e-breakglass (admin, in the lab's
# OPENPROJECT_PASSWORD__LOGIN__BYPASS__LOGINS). Both get a fresh random password
# and are locked again when the script ends.
#
#   ./scripts/e2e-password-login.sh
set -euo pipefail
cd "$(dirname "$0")/.."

OP="${OP:-https://localhost:8443}"
CA="${CA:-certs/lab-ca.crt}"
LOCAL_USER=e2e-local
BREAK_GLASS=e2e-breakglass
PASSWORD="E2e-$(openssl rand -hex 12)"

work=$(mktemp -d)
jar="$work/cookies"
CURL=(curl --cacert "$CA" -b "$jar" -c "$jar")

fail() { echo "FAIL: $*" >&2; exit 1; }
runner() {
  docker compose exec -T -e E2E_PASSWORD="$PASSWORD" openproject \
    bash -lc "cd /app && bundle exec rails runner '$1'" 2>/dev/null | tail -1
}

cleanup() {
  runner "User.where(login: %w[$LOCAL_USER $BREAK_GLASS]).find_each { |u| u.update_columns(status: User.statuses[:locked]) }" >/dev/null || true
  [ -n "${E2E_KEEP:-}" ] && echo "work dir: $work" || rm -rf "$work"
}
trap cleanup EXIT

# Token of the password form on /login/internal (per-form CSRF tokens: the page
# also has other forms). The form posts to /login.
login_form_token() {
  "${CURL[@]}" -fsS "$OP/login/internal" -o "$work/internal.html"
  sed -n '/<form[^>]*action="\/login"/,/<\/form>/p' "$work/internal.html" \
    | grep -o 'name="authenticity_token" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//'
}

# POST /login; prints the HTTP status and the Location header.
password_login() {
  local token
  token=$(login_form_token)
  [ -n "$token" ] || fail "no password form on $OP/login/internal"
  "${CURL[@]}" -sS -o "$work/body" -D "$work/headers" -w '%{http_code}' -X POST \
    --data-urlencode "authenticity_token=$token" --data-urlencode "username=$1" \
    --data-urlencode "password=$2" "$OP/login"
}

started=$(date -u +%Y-%m-%dT%H:%M:%SZ)

echo "0) password login policy and test accounts"
policy=$(runner "
  def account(login, admin)
    u = User.find_by(login: login) || User.new(login: login, firstname: %q(E2E), lastname: login, mail: %Q(#{login}@example.invalid))
    u.admin = admin
    u.password = u.password_confirmation = ENV.fetch(%q(E2E_PASSWORD))
    u.force_password_change = false
    u.status = User.statuses[:active]
    u.failed_login_count = 0
    u.save!
  end
  account(%q($LOCAL_USER), false)
  account(%q($BREAK_GLASS), true)
  puts [Users::PasswordLogin.mode, Users::PasswordLogin.bypass_logins.join(%q(,))].join(%q( ))
" || true)
[ -n "$policy" ] || fail "could not create the test accounts"
echo "   $policy"
[[ "$policy" == "none "* ]] || fail "password login is not 'none' (got '$policy'); start the lab with docker compose up -d"
[[ ",${policy#none }," == *",$BREAK_GLASS,"* ]] || fail "$BREAK_GLASS is not in OPENPROJECT_PASSWORD__LOGIN__BYPASS__LOGINS"

echo "1) /login shows SSO only, /login/internal shows the password form"
"${CURL[@]}" -fsS "$OP/login" -o "$work/login.html"
grep -q 'oidc_login' "$work/login.html" || fail "no SSO button on /login"
if sed -n '/<main/,/<\/main>/p' "$work/login.html" | grep -q 'name="password"'; then
  fail "/login still shows a password field"
fi
grep -q 'name="password"' <(curl --cacert "$CA" -fsS "$OP/login/internal") || fail "/login/internal has no password field"

echo "2) regular local user $LOCAL_USER is refused, even with the right password"
status=$(password_login "$LOCAL_USER" "$PASSWORD")
[ "$status" = "422" ] || fail "$LOCAL_USER: POST /login answered $status, expected 422"

echo "3) break-glass admin $BREAK_GLASS signs in with a password"
status=$(password_login "$BREAK_GLASS" "$PASSWORD")
where=$(tr -d '\r' < "$work/headers" | sed -n 's/^[Ll]ocation: //p' | tail -1)
[ "$status" = "302" ] && [[ "$where" != *"/login"* ]] || fail "$BREAK_GLASS: POST /login answered $status ${where:-}"
# Core passes through its authentication stages (/two_factor_authentication/request).
after=$("${CURL[@]}" -fsS -L -o /dev/null -w '%{url_effective}' "$where")
[[ "$after" != *"/login"* ]] || fail "$BREAK_GLASS ended on $after"
me=$("${CURL[@]}" -sS -H "X-Requested-With: XMLHttpRequest" "$OP/api/v3/users/me")
echo "$me" | grep -q "\"login\":\"$BREAK_GLASS\"" || fail "api/v3/users/me is not $BREAK_GLASS: ${me:0:200}"
"${CURL[@]}" -sS -o /dev/null "$OP/logout"

echo "3b) a forced password change is not logged as a failure"
runner "User.find_by!(login: %q($BREAK_GLASS)).update_columns(force_password_change: true)" >/dev/null
rm -f "$jar"
status=$(password_login "$BREAK_GLASS" "$PASSWORD")
[ "$status" = "422" ] && grep -q 'name="new_password"' "$work/body" || fail "$BREAK_GLASS: expected the password change form, got $status"
runner "User.find_by!(login: %q($BREAK_GLASS)).update_columns(force_password_change: false)" >/dev/null

echo "4) access log"
sleep 1
access=$(docker compose logs --no-log-prefix --since "$started" openproject 2>/dev/null | grep -F '[oidc_login.access]' || true)
echo "$access" | grep -q "\"event\":\"password_login_failed\".*\"login\":\"$LOCAL_USER\".*\"break_glass\":false" \
  || fail "no password_login_failed line for $LOCAL_USER"
echo "$access" | grep -q "\"event\":\"password_login\".*\"login\":\"$BREAK_GLASS\".*\"admin\":true,\"break_glass\":true" \
  || fail "no password_login (break_glass) line for $BREAK_GLASS"
if echo "$access" | grep -q "\"event\":\"password_login_failed\".*\"login\":\"$BREAK_GLASS\""; then
  fail "the forced password change for $BREAK_GLASS was logged as password_login_failed"
fi
stored=$(runner "puts OidcLogin::AccessEvent.where(login: %w[$LOCAL_USER $BREAK_GLASS], created_at: Time.zone.parse(%q($started))..).distinct.pluck(:event).sort.join(%q(,))")
echo "   stored: ${stored:-none}"
[ "$stored" = "password_login,password_login_failed" ] || fail "password events not stored for the admin page"

echo "5) SSO cannot take over the break-glass account"
guard=$(runner "
  def decide(login)
    store = OpenProject::OmniAuth::Authorization::DecisionStore.new
    hash = OmniAuth::AuthHash.new(provider: %q(oidc_login), uid: %Q(e2e-#{login}), info: { login: login })
    OpenProject::OidcLogin::BreakGlass.authorize_sso(store, hash)
    store.decision.approve? ? %q(approve) : %q(reject)
  end
  puts [decide(%q($BREAK_GLASS)), decide(%q($LOCAL_USER))].join(%q( ))
")
[ "$guard" = "reject approve" ] || fail "takeover guard answered '$guard', expected 'reject approve'"

echo "OK - password login is off for regular users, the break-glass admin still signs in, and both are logged"
