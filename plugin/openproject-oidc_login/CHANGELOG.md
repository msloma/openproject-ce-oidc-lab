# Changelog

All notable changes to this plugin. Versions follow [Semantic Versioning](https://semver.org/):
a minor version may raise the minimum OpenProject version, a major version changes
configuration in a way that needs action.

## Unreleased

### Added
- Per-IP rate limit on `/oidc_login/start`, `/auth/oidc_login` and the callback
  (`OIDC_LOGIN_RATE_LIMIT`, `OIDC_LOGIN_RATE_LIMIT_START`, `OIDC_LOGIN_RATE_LIMIT_CALLBACK`, default
  60 requests a minute each). Over the limit: 429 with `Retry-After` and a `rate_limited` access log event.
- Access log events `user_created` (just-in-time user creation) and `identity_linked` (IdP identity
  linked to an existing user); `groups_synced` lists groups created on the fly under `created`.
- `SECURITY.md`: protections of the login flow, security tests and results.
- Security tests: `test/callback_security_test.rb` (in-process, against the OIDC gems OpenProject
  bundles) and, in the lab, `scripts/e2e-security.sh`. Both run in CI and in `scripts/upgrade-check.sh`.
- `id_token_verification` compatibility check.
- `UPGRADE_CHECKLIST.md`: the core APIs the plugin relies on, the check covering each one and the
  manual review to do before upgrading OpenProject. A unit test keeps it in step with the code.
- `host_settings` compatibility check (`Setting.protocol`, `Setting.host_name`,
  `OpenProject::Configuration.rails_relative_url_root`, used for the redirect URI).
- Verified on OpenProject 18.0.0. The lab and CI use the stable `18` image instead of `18-rc`.

### Security
- id_tokens whose `azp` is another client, or with several audiences and no `azp`, are refused
  (OIDC Core 3.1.3.7). So are id_tokens with an `iat` more than 60 s in the future. The bundled
  gem checked neither.

## 0.1.0 - 2026-11-28

First packaged release, tested on OpenProject 18.

### Added
- OIDC login button on the login page for one provider configured with `OIDC_LOGIN_*`
  variables (discovery, signed id_token, `sub` or `oid` as stable id), without the Enterprise
  SSO add-on.
- Just-in-time user provisioning through OpenProject's own OmniAuth services.
- Group sync limited to prefixed groups (`OIDC_LOGIN_GROUP_PREFIX`) or a claim map
  (`OIDC_LOGIN_GROUP_MAP`).
- RP-initiated logout at the identity provider (`OIDC_LOGIN_LOGOUT_AT_IDP`).
- SSO access log: tagged JSON log lines, a database table with retention and an admin page
  under Administration > Authentication.
- Compatibility check at boot (`OIDC_LOGIN_COMPATIBILITY_CHECK`) and
  `rake openproject_oidc_login:check`.
- Plugin migrations are applied after `db:schema:load`, so the first start on an empty
  database works.
- Entra group overage (groups claim replaced by a Graph pointer) is logged and leaves the
  user's group memberships unchanged.
