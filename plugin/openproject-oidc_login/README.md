# openproject-oidc_login

OpenID Connect single sign-on for **OpenProject Community Edition**, without the Enterprise
SSO add-on. One identity provider (Keycloak, Microsoft Entra ID, or any OIDC provider with
discovery), configured with `OIDC_LOGIN_*` environment variables.

- "Continue with ..." button on the login page, password login keeps working
- users created on first login (JIT) and matched on a stable claim (`sub`, or `oid` for Entra)
- optional group sync, limited to groups with a prefix (default `op-`) or listed in a map
- logout also ends the session at the identity provider (RP-initiated logout)
- SSO access log: JSON log lines plus an admin page under Administration > Authentication
- compatibility check at boot and as a rake task, so an OpenProject upgrade can't break login silently

License: GPL-3.0 (same as OpenProject). Changes: [CHANGELOG.md](CHANGELOG.md).

## Supported versions

| Plugin | OpenProject | Ruby | Tested in CI |
|---|---|---|---|
| 0.1.x | 18.x | the image's Ruby (>= 3.3) | `18` (latest 18.x release) and nightly `dev`, every push and weekly |

On another major version the plugin logs a warning and relies on its compatibility check (below).
Always run `rake openproject_oidc_login:check` on the new version before upgrading production.

## Install

The plugin is a gem that lives in the
[openproject-ce-oidc-lab](https://github.com/msloma/openproject-ce-oidc-lab) repository under
`plugin/openproject-oidc_login`. Each release is a git tag `vX.Y.Z` with the built `.gem`
attached to the GitHub release. Pin a tag: never install from `main`.

### Docker (all-in-one or compose)

This follows OpenProject's "Docker: install plugins" recipe. Next to your compose file, create
`Gemfile.plugins`:

```ruby
gem "openproject-oidc_login",
    git: "https://github.com/msloma/openproject-ce-oidc-lab.git",
    tag: "v0.1.0",
    glob: "plugin/openproject-oidc_login/*.gemspec"
```

and a `Dockerfile`:

```dockerfile
FROM openproject/openproject:18
COPY Gemfile.plugins /app/
RUN bundle config unset deployment && bundle install && bundle config set deployment 'true'
RUN ./docker/prod/setup/precompile-assets.sh
```

Build it, use the new image instead of `openproject/openproject`, and set the environment
variables below. Database migrations run when the container starts.

Without network access to GitHub at build time, download `openproject-oidc_login-X.Y.Z.gem`
from the release, then:

```dockerfile
COPY openproject-oidc_login-0.1.0.gem /tmp/
RUN gem unpack /tmp/openproject-oidc_login-0.1.0.gem --target /app/vendor/plugins \
 && mv /app/vendor/plugins/openproject-oidc_login-0.1.0 /app/vendor/plugins/openproject-oidc_login \
 && echo 'gem "openproject-oidc_login", path: "/app/vendor/plugins/openproject-oidc_login"' > /app/Gemfile.plugins
```

followed by the same `bundle install` and `precompile-assets.sh` lines.

### Packaged installation (DEB/RPM)

Add the same `gem ...` line to `/etc/openproject/Gemfile.custom`, then run
`sudo openproject configure`. It installs the gem, runs the migrations and restarts OpenProject.
Set the variables with `sudo openproject config:set OIDC_LOGIN_ENABLED=true` and so on.

### After installing

```bash
bundle exec rake openproject_oidc_login:check   # docker: docker compose exec openproject bash -lc 'cd /app && bundle exec rake openproject_oidc_login:check'
```

It prints one line per core internal the plugin uses and fails if one is missing.

## Identity provider setup

Register a confidential web client:

- redirect URI: `https://<openproject host>/auth/oidc_login/callback`
- post-logout redirect URI: `https://<openproject host>/` (or `OIDC_LOGIN_POST_LOGOUT_REDIRECT_URI`)
- scopes: `openid email profile`, plus a `groups` claim if you use group sync

Microsoft Entra ID: set `OIDC_LOGIN_UID_CLAIM=oid` (Entra's `sub` differs per app) and
`OIDC_LOGIN_CLIENT_AUTH_METHOD=post`. Entra puts group **object ids** in the token, so map them
with `OIDC_LOGIN_GROUP_MAP`. Above about 200 groups Entra leaves the claim out (group overage):
the plugin logs a warning and leaves that user's memberships unchanged. A full example is
[env/entra.env.example](https://github.com/msloma/openproject-ce-oidc-lab/blob/main/env/entra.env.example).

## Configuration

All variables start with `OIDC_LOGIN_`.

| Variable | Default | Notes |
|---|---|---|
| `ENABLED` | `false` | turns the plugin on |
| `ISSUER`, `CLIENT_ID`, `CLIENT_SECRET` | | required; endpoints come from `<ISSUER>/.well-known/openid-configuration` |
| `DISPLAY_NAME` | `Single Sign-On` | button text |
| `SCOPE` | `openid email profile` | |
| `UID_CLAIM` | `sub` | `oid` for Entra |
| `LOGIN_CLAIM` | `preferred_username` | OpenProject login of new users |
| `EMAIL_CLAIMS` | `email,upn,preferred_username` | first one that has a value |
| `CLIENT_AUTH_METHOD` | `basic` | `post` = client_secret_post |
| `PROMPT` | | e.g. `select_account`, `login` |
| `GROUP_SYNC` | `false` | sync group memberships at each login |
| `GROUP_PREFIX` | `op-` | only groups with this prefix are managed; others are never touched |
| `GROUP_CREATE` | `true` | create missing managed groups |
| `GROUP_MAP` | | JSON `{"claim value":"OpenProject group"}` |
| `GROUPS_CLAIM` | `groups` | |
| `REDIRECT_URI` | from OpenProject's host name | override behind an unusual proxy |
| `ADDITIONAL_FORM_ACTION_URLS` | | extra origins for the CSP `form-action` |
| `LOGOUT_AT_IDP` | `true` | `false` = log out of OpenProject only |
| `END_SESSION_ENDPOINT` | from discovery | override when discovery doesn't publish it |
| `POST_LOGOUT_REDIRECT_URI` | OpenProject home | must be registered at the IdP |
| `ACCESS_LOG` | `true` | `false` turns off log lines and stored events |
| `ACCESS_LOG_DB` | `true` | `false` = log lines only, no table or admin page data |
| `ACCESS_LOG_RETENTION_DAYS` | `90` | older stored events are deleted (at most hourly); `0` keeps all |
| `RATE_LIMIT` | `true` | per-IP rate limit on the SSO endpoints, see [SECURITY.md](SECURITY.md) |
| `RATE_LIMIT_START` | `60/60` | requests / seconds per IP on `/oidc_login/start` and `/auth/oidc_login` |
| `RATE_LIMIT_CALLBACK` | `60/60` | requests / seconds per IP on `/auth/oidc_login/callback` |
| `COMPATIBILITY_CHECK` | `disable` | what to do at boot when the core is incompatible: `disable`, `strict`, `warn`, `off` |
| `ALLOW_HTTP` | `false` | development only: allow an `http://` issuer |

Keep a local admin account with a password as a break-glass login.

## Access log

Each SSO event writes one line to the OpenProject log, tagged for log shippers:

```
[oidc_login.access] {"event":"login_succeeded","at":"2026-11-28T07:20:22.380Z","provider":"oidc_login","ip":"172.18.0.1","user_agent":"Mozilla/5.0 ...","request_id":"bf3b...","uid":"e91b...","user_id":9,"login":"carol"}
```

| `event` | Level | When |
|---|---|---|
| `login_succeeded` | info | IdP login accepted and the OpenProject user authorized |
| `login_failed` | warn | error in the OIDC flow: missing or forged `state`, CSRF, IdP error, invalid token (`reason`, `phase`) |
| `login_denied` | warn | IdP login fine, but OpenProject refused the user (locked, registration disabled, invalid attributes) |
| `logout` | info | SSO session ended; `idp: true` when the IdP session was ended too |
| `user_created` | info | first SSO login created the OpenProject user (just-in-time) |
| `identity_linked` | info | first SSO login linked the IdP identity to an existing user (same login or e-mail, invitation) |
| `groups_synced` | info | managed group memberships changed (`added`, `removed`, and `created` for groups made on the fly) |
| `rate_limited` | warn | too many requests to the SSO endpoints from one IP (once per window) |

Personal data is limited to user id, login, external id, IP address and user agent: no e-mail,
tokens or claims. Wrong passwords never reach OpenProject; they stay in the IdP's own logs.

Events are also stored in the `oidc_login_access_events` table and shown to admins in
**Administration > Authentication > SSO access log**, filterable by event and login.

## Security

[SECURITY.md](SECURITY.md) lists what protects the login flow (state, nonce, PKCE, id_token
checks, CSRF, rate limiting), the security tests and the results of the last run. On top of the
checks of the bundled OIDC gem, the plugin refuses id_tokens whose `azp` is another client (or
that have several audiences and no `azp`) and id_tokens issued in the future.

## Upgrading OpenProject

The plugin relies on OpenProject internals (the OmniAuth callback, provisioning services, hooks,
two private methods it patches for logout), so any core release can break it.

- **At boot** it checks the classes, methods and routes it needs. With
  `COMPATIBILITY_CHECK=disable` (default) a failure logs an error and turns the plugin off: no SSO
  button, no patches, password login still works. `strict` stops the boot (for CI and staging),
  `warn` logs and keeps the plugin on, `off` skips the check.
- **`rake openproject_oidc_login:check`** runs the same checks plus checks on the core source
  (hook calls, group service parameters, translations) and exits non-zero on a failure.

Recommended upgrade: follow [UPGRADE_CHECKLIST.md](UPGRADE_CHECKLIST.md). It lists every core API
the plugin relies on, the check that covers it and what breaks without it, plus the manual review
of the release. In the lab repository, `scripts/upgrade-check.sh <version>` runs the automated part
(rake task, smoke test, end-to-end SSO and emergency admin logins) on any OpenProject image tag.

## Why not OpenProject's AuthPlugin

In the core, `OpenProject::Plugins::AuthPlugin.providers` filters every provider through
`EnterpriseToken.allows_to?(:sso_auth_providers)`, so a provider registered there is ignored in
the Community Edition. This plugin mounts its own OmniAuth middleware and reuses only the core
callback and provisioning services, which have no such check. No Enterprise code is touched.

## Known limitations

- no back-channel logout (logout started by the IdP)
- no direct login (skipping the login page)
- Entra group overage (more than about 200 groups) is not resolved through Microsoft Graph

## Development

```bash
for t in test/*_test.rb; do ruby -Ilib "$t"; done   # plain-Ruby unit tests, no Rails needed
gem build openproject-oidc_login.gemspec            # builds openproject-oidc_login-X.Y.Z.gem
```

The [lab repository](https://github.com/msloma/openproject-ce-oidc-lab) runs OpenProject with
Keycloak in Docker, with smoke and end-to-end login tests (`scripts/e2e-login.sh`) and security
tests (`scripts/e2e-security.sh`). `test/callback_security_test.rb` needs the OIDC gems OpenProject
bundles: it skips without them, see the file for how to run it.

### Releasing

1. Update `VERSION` in `lib/oidc_login_core/version.rb` and move the `Unreleased` entries in
   `CHANGELOG.md` under the new version.
2. Merge to `main`, then push a tag: `git tag v0.1.0 && git push origin v0.1.0`.
3. The release workflow checks the tag matches the version, runs the unit tests, builds the gem
   and publishes a GitHub release with the `.gem` attached.
