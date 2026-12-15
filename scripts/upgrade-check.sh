#!/usr/bin/env bash
# Automated part of the upgrade checklist (plugin/openproject-oidc_login/UPGRADE_CHECKLIST.md):
# builds the lab on an OpenProject version, then runs every check against it and prints a summary.
#
#   ./scripts/upgrade-check.sh 18.0.0            # upgrade the lab's database to that version
#   ./scripts/upgrade-check.sh 19.0.0 --fresh    # start from an empty database (docker compose down -v)
#
# The version is any tag of the openproject/openproject image (18, 18.1.2, 19-rc, dev ...).
# The lab stays up afterwards, for the manual part of the checklist.
# Summary in upgrade-check-<version>.log. Exit code 1 if any step failed.
set -uo pipefail
cd "$(dirname "$0")/.."

VERSION="${1:-}"
FRESH=false
[[ "${2:-}" == "--fresh" ]] && FRESH=true
if [[ -z "$VERSION" || "$VERSION" == -* ]]; then
  echo "usage: $0 <openproject-image-tag> [--fresh]" >&2
  exit 2
fi

export OPENPROJECT_VERSION="$VERSION"
LOG="upgrade-check-${VERSION}.log"
PLUGIN_DIR=plugin/openproject-oidc_login
OP="https://localhost:8443"
CA="certs/lab-ca.crt"
RESULTS=()

# step "<name>" <command...>: runs the command, records PASS/FAIL, keeps going.
step() {
  local name="$1"; shift
  echo
  echo "=== $name"
  if "$@"; then
    RESULTS+=("PASS  $name")
  else
    RESULTS+=("FAIL  $name")
  fi
}

op_exec() { docker compose exec -T openproject bash -lc "cd /app && $1"; }

unit_tests() {
  (cd "$PLUGIN_DIR" && for t in test/*_test.rb; do ruby -Ilib "$t" || exit 1; done)
}

start_lab() {
  if $FRESH; then docker compose down -v; fi
  docker compose build --pull openproject && docker compose up -d || return 1
  for i in $(seq 1 90); do
    if curl -fsS -o /dev/null --cacert "$CA" "$OP/health_checks/default" 2>/dev/null; then
      echo "OpenProject is up after $((i * 10))s"
      return 0
    fi
    sleep 10
  done
  echo "OpenProject did not become healthy in 15 minutes"
  docker compose logs --tail 100 openproject
  return 1
}

running_version() {
  op_exec 'bundle exec rails runner "puts OpenProject::VERSION.to_semver"' | tail -1
}

plugin_enabled_at_boot() {
  op_exec 'bundle exec rails runner "c = OidcLoginCore::Compatibility; abort(%(disabled: #{c.blocked_reason})) if c.blocked?; puts :enabled"'
}

# The in-process callback security tests, on the OIDC gems this OpenProject version bundles.
callback_security() {
  docker compose cp "$PLUGIN_DIR/test/callback_security_test.rb" openproject:/tmp/callback_security_test.rb &&
    op_exec 'bundle exec ruby -Ivendor/plugins/openproject-oidc_login/lib /tmp/callback_security_test.rb'
}

# Production images ship without frontend sources, so the rake task skips this check.
# Fetch the controller from the opf/openproject tag the image was built from.
stimulus_from_github() {
  local ref path tmp
  ref="$(op_exec 'cat PRODUCT_VERSION 2>/dev/null' | tr -d '[:space:]')"
  [[ "$ref" == v* ]] || ref=dev
  path=frontend/src/stimulus/controllers/dynamic/omniauth-direct-login.controller.ts
  tmp="$(mktemp -d)"
  mkdir -p "$tmp/$(dirname "$path")"
  echo "opf/openproject@$ref:$path"
  curl -fsS "https://raw.githubusercontent.com/opf/openproject/$ref/$path" -o "$tmp/$path" || {
    echo "could not download $path at $ref (moved or renamed?)"; rm -rf "$tmp"; return 1; }
  ruby -I"$PLUGIN_DIR/lib" -e '
    require "oidc_login_core/config"; require "oidc_login_core/logout"; require "oidc_login_core/compatibility"
    c = OidcLoginCore::Compatibility
    results = c.run(c.frontend_checks(ARGV[0]))
    results.each { |r| puts r }
    exit(results.any? && c.failures(results).empty?)' "$tmp"
  local rc=$?
  rm -rf "$tmp"
  return $rc
}

{
  echo "openproject-oidc_login upgrade check: OpenProject image tag $VERSION ($(date -u +%FT%TZ))"
  echo "plugin $(ruby -I"$PLUGIN_DIR/lib" -e 'require "oidc_login_core/version"; puts OidcLoginCore::VERSION'), lab commit $(git rev-parse --short HEAD 2>/dev/null || echo '?')"

  step "unit tests" unit_tests
  step "build and start the lab on $VERSION" start_lab
  echo "running OpenProject $(running_version)"
  op_exec 'grep -A3 "opf/omniauth-openid-connect" Gemfile.lock | grep -E "revision|omniauth-openid-connect \("'
  step "rake openproject_oidc_login:check" op_exec 'bundle exec rake openproject_oidc_login:check'
  step "plugin not disabled at boot" plugin_enabled_at_boot
  step "stimulus_direct_login (core source on GitHub)" stimulus_from_github
  step "smoke test" ./scripts/smoke-test.sh
  step "e2e SSO login, group sync, logout" ./scripts/e2e-login.sh
  step "e2e password login off, emergency admin" ./scripts/e2e-password-login.sh
  step "callback security tests (state, nonce, tokens) on the bundled gems" callback_security
  step "e2e security: CSRF, state, replay, rate limit" ./scripts/e2e-security.sh

  echo
  echo "=== Summary (OpenProject $VERSION)"
  printf '%s\n' "${RESULTS[@]}"
  if printf '%s\n' "${RESULTS[@]}" | grep -q '^FAIL'; then
    echo "Some checks failed: do not upgrade production with this plugin version. See $LOG."
    echo "Then do the manual review: section 2 of $PLUGIN_DIR/UPGRADE_CHECKLIST.md"
    exit 1
  fi
  echo "All automated checks passed. Next: the manual review, section 2 of $PLUGIN_DIR/UPGRADE_CHECKLIST.md"
} 2>&1 | tee "$LOG"
exit "${PIPESTATUS[0]}"
