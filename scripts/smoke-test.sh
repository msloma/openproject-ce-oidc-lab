#!/usr/bin/env bash
# Quick checks after `docker compose up -d --build` (OpenProject needs a few minutes on first boot).
# Everything goes through the TLS proxy, with the lab CA from ./certs.
set -euo pipefail
cd "$(dirname "$0")/.."

ISSUER="https://keycloak.localhost:8443/realms/openproject"
OP="https://localhost:8443"
CA="certs/lab-ca.crt"
# keycloak.localhost may not resolve on the host (curl/OS dependent): pin it to the proxy
CURL=(curl -fsS --cacert "$CA" --resolve keycloak.localhost:8443:127.0.0.1)

echo "1) Keycloak discovery over https (from host, lab CA)"
"${CURL[@]}" "$ISSUER/.well-known/openid-configuration" | grep -o '"issuer":"[^"]*"'

echo "2) Keycloak discovery over https (from the OpenProject container, same issuer)"
# curl hard-wires *.localhost to 127.0.0.1 (RFC 6761); Ruby uses the resolver, which
# returns the proxy's network alias. Pin curl to the same address.
docker compose exec -T openproject bash -c \
  'curl -fsS --resolve "keycloak.localhost:8443:$(getent hosts keycloak.localhost | cut -d" " -f1)" "$0"' \
  "$ISSUER/.well-known/openid-configuration" | grep -o '"issuer":"[^"]*"'

echo "3) Plugin loaded, enabled, ALLOW_HTTP off, Ruby trusts the lab CA (real discovery)"
docker compose exec -T openproject bash -lc 'cd /app && bundle exec rails runner "
  puts Gem.loaded_specs.key?(%q(openproject-oidc_login))
  puts OidcLoginCore::Config.enabled?
  abort(%q(ALLOW_HTTP must be false)) if OidcLoginCore::Config.allow_http?
  puts OpenIDConnect::Discovery::Provider::Config.discover!(OidcLoginCore::Config.issuer).token_endpoint
  puts OidcLoginCore::Config.redirect_uri
"'

echo "4) Start page reachable"
"${CURL[@]}" -o /dev/null -w "%{http_code}\n" "$OP/oidc_login/start"

echo "5) Login page shows the button"
"${CURL[@]}" "$OP/login" | grep -q "auth-provider-oidc_login" && echo "button found"

echo "6) Plain http is redirected to https"
curl -sS -o /dev/null -w "%{http_code} -> %{redirect_url}\n" "http://localhost:8080/login" \
  | grep -E "^301 -> https://localhost:8443/login$"

echo "OK - now open $OP/login (trust $CA first) and log in as alice/alice, bob/bob or carol/carol"
