#!/usr/bin/env bash
# Quick checks after `docker compose up -d --build` (OpenProject needs a few minutes on first boot).
set -euo pipefail

ISSUER="http://keycloak.localhost:8081/realms/openproject"
OP="http://localhost:8080"

echo "1) Keycloak discovery (from host)"
curl -fsS "$ISSUER/.well-known/openid-configuration" | grep -o '"issuer":"[^"]*"'

echo "2) Keycloak discovery (from the OpenProject container, same issuer)"
# Ruby, not curl: recent curl versions resolve *.localhost to 127.0.0.1 without asking DNS,
# while OpenProject's back-channel (Ruby) uses the compose network alias.
docker compose exec -T openproject ruby -rnet/http -e "puts Net::HTTP.get(URI(ARGV[0]))" \
  "$ISSUER/.well-known/openid-configuration" | grep -o '"issuer":"[^"]*"'

echo "3) Plugin loaded and enabled"
docker compose exec -T openproject bash -lc \
  'cd /app && bundle exec rails runner "puts Gem.loaded_specs.key?(%q(openproject-oidc_login)); puts OidcLoginCore::Config.enabled?"'

echo "4) Start page reachable"
curl -fsS -o /dev/null -w "%{http_code}\n" "$OP/oidc_login/start"

echo "5) Login page shows the button"
curl -fsS "$OP/login" | grep -q "auth-provider-oidc_login" && echo "button found"

echo "OK - now log in from the browser as alice/alice, bob/bob or carol/carol"
