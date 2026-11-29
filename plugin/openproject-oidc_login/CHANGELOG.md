# Changelog

All notable changes to this plugin. Versions follow [Semantic Versioning](https://semver.org/):
a minor version may raise the minimum OpenProject version, a major version changes
configuration in a way that needs action.

## Unreleased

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
