# Upgrade checklist

The plugin cannot use OpenProject's public auth plugin API (it is Enterprise-gated), so it relies
on core internals that any release may rename or change. Run this checklist **before** upgrading
OpenProject in production: on every major release, and on minor releases when their changelog
touches authentication, OmniAuth, users, groups or the login page.

Most of it is automated. The checks have stable names (`callback_route`, `pkce_hooks`, ...): the
table in section 3 says what each one protects, so a failure points straight to the code to fix.
`test/upgrade_checklist_test.rb` fails if a check is added to the code but not to this file.

## 1. Automated run

From the root of the lab repository, against the OpenProject image tag you want to move to:

```bash
./scripts/upgrade-check.sh 18.0.0          # any tag of openproject/openproject: 18, 18.1, 19-rc, dev ...
./scripts/upgrade-check.sh 19.0.0 --fresh  # same, on an empty database instead of upgrading the lab's one
```

The script builds the lab image on that version, starts it with Keycloak, then runs, in order:

| Step | What it proves |
|---|---|
| unit tests (`test/*_test.rb`) | the plugin's own logic, without OpenProject |
| `rake openproject_oidc_login:check` | every core API in section 3 is still there (classes, methods with arity, routes, translations, hook calls and parameters in the core source) |
| plugin not disabled at boot | the boot check (`OIDC_LOGIN_COMPATIBILITY_CHECK`) found nothing missing |
| `stimulus_direct_login` from GitHub | the same check on the Stimulus controller of the matching opf/openproject git tag, for images that ship without `frontend/src` (where the rake task skips it) |
| `scripts/smoke-test.sh` | discovery over TLS, plugin loaded, login button on `/login` |
| `scripts/e2e-login.sh` | a real SSO login (PKCE, JIT provisioning, group sync), logout at the IdP, access log |
| `scripts/e2e-password-login.sh` | password login off, emergency admin, password events in the access log |
| `test/callback_security_test.rb` in the container | state, nonce, replayed or tampered id_tokens, wrong issuer or audience are still refused by the OIDC gems this version bundles (`opf/omniauth-openid-connect`, `openid_connect`, `json-jwt`), see [SECURITY.md](SECURITY.md) |
| `scripts/e2e-security.sh` | CSRF on the request phase, forged state, login CSRF, replayed callback and code, rate limit, JIT audit event |

It ends with a summary and writes it to `upgrade-check-<version>.log`. Any `FAIL` means: do not
upgrade production with this plugin version. CI runs the same checks on every push and weekly
(`.github/workflows/compatibility.yml`), on the current stable major and on the nightly `dev`.

Without the lab (your own staging), the minimum is:

```bash
bundle exec rake openproject_oidc_login:check     # in the OpenProject directory, e.g. /app in Docker
```

then one SSO login, one logout and one emergency admin login by hand.

## 2. Manual review

Things a script cannot judge. Read the OpenProject release notes and the diff of the files below
between the current and the new version (`git diff v18.0.0..v19.0.0 -- <path>` in an
[opf/openproject](https://github.com/opf/openproject) checkout).

- [ ] **Release notes**: anything about OmniAuth, OpenID Connect, SSO, login, logout, CSP, password
  login, groups or user provisioning.
- [ ] **Enterprise gating** (`lib/open_project/plugins/auth_plugin.rb`, `app/models/enterprise_token.rb`):
  if `AuthPlugin.providers` no longer checks `sso_auth_providers`, the plugin could move to the public
  API and drop most of section 3. Open an issue.
- [ ] **OIDC in core** (`modules/openid_connect`): if core starts handling `/auth/:provider` itself
  for non-Enterprise providers, our middleware and core may both answer `/auth/oidc_login`.
- [ ] **`omniauth-openid-connect` gem** (`Gemfile.lock`, the opf fork): new version? Native PKCE? If the
  strategy sends its own `code_challenge`, remove ours (`lib/oidc_login_core/pkce.rb`) to avoid sending two.
- [ ] **`OmniAuth::FlexibleBuilder`** (`modules/auth_plugins`): still extends the OpenIDConnect strategy
  class? If not, `OidcLoginCore::Strategy.new` is no longer needed (harmless if left).
- [ ] **Provisioning** (`app/services/authentication/omniauth_service.rb`): user matching by
  `identity_url`, `oauth_allow_remapping_of_existing_users`, which auth hash fields are read.
- [ ] **Login and logout** (`app/controllers/account_controller.rb`, `app/services/users/login_service.rb`):
  the plugin prepends `perform_post_logout` and `default_retained_keys`, both private. Check that
  their meaning did not change, not only their arity.
- [ ] **Ruby version** of the image: the gem needs Ruby >= 3.3.
- [ ] **Admin page**: open Administration > Authentication > SSO access log and check it renders
  (Primer components and the pagination helper are core UI).

## 3. Core APIs the plugin relies on

"Boot" checks run at every start and switch the plugin off when they fail (password login keeps
working). "Rake" checks run only in `rake openproject_oidc_login:check` and CI. "E2E" means only
the end-to-end scripts would notice.

| Core API | Used for | Check | When | If it breaks |
|---|---|---|---|---|
| route `/auth/:provider/callback` → `OmniAuthLoginController#callback` | finishing the login in core | `callback_route`, `callback_controller` | rake, boot | SSO login fails after the IdP |
| `Authentication::OmniauthService` | JIT user creation and matching | `omniauth_service` | boot | SSO login fails |
| `PluginAuthProvider.find_or_create_by!` | auth provider record `oidc_login` | `plugin_auth_provider` | boot | users not linked to the provider |
| `UserAuthProviderLink.with_identity_url` | finding users by `oidc_login:<sub>` | `user_auth_provider_link` | boot | second login creates a duplicate or fails |
| `OpenProject::Hook::Listener`, `ViewListener.render_on` | hooks below | `hook_listeners` | boot | no button, no group sync |
| hook `view_account_login_auth_provider` | SSO button on `/login` | `hook_login_button` | rake | button missing |
| hook `omniauth_user_authorized` (with `auth_hash`, `controller`) | group sync, access log, takeover guard | `hook_omniauth_user_authorized` | rake | groups not synced, no `login_succeeded` |
| hook `user_logged_in` (with `user`, `request`, `session`) | access log for password logins | `hook_user_logged_in` | rake | no `password_login` events |
| `session[:omniauth_provider]` | knowing a session came from SSO (logout at IdP) | `session_omniauth_provider` | rake | logout stays local |
| `Groups::CreateService`, `Groups::UpdateService`, `Group`, `User.system` | group sync | `group_services` | boot | group sync fails |
| `add_user_ids` / `remove_user_ids` service params | group membership changes | `group_membership_params` | rake | memberships not changed |
| `ApplicationController#append_content_security_policy_directives` | IdP origin in CSP `form-action` on the start page | `content_security_policy` | boot | browser blocks the POST to the IdP |
| Stimulus controller `omniauth-direct-login` | auto-submit of the start page | `stimulus_direct_login` | rake (when frontend sources exist), upgrade script | user must click "Continue" |
| translations `account.continue_with_provider`, `account.omniauth_direct_login_*` | button and start page texts | `translations` | rake | "translation missing" texts |
| `ApplicationController#require_admin`, `PaginationHelper` | SSO access log admin page | `admin_page` | boot | admin page errors |
| `AccountController#perform_post_logout(prev_session, prev_user)` (private) | RP-initiated logout at the IdP | `logout_hook_point` | boot | logout stays local |
| `Users::LoginService#default_retained_keys` (private) | keeping the `id_token` across session reset | `login_session_retention` | boot | logout at IdP without `id_token_hint` |
| gem `opf/omniauth-openid-connect`: `OmniAuth::Strategies::OpenIDConnect` (`request_phase`, `callback_phase`, `user_info`, `access_token`), `OpenIDConnect::Discovery::Provider::Config.discover!` | the OIDC flow itself | `openid_connect_strategy` | boot | SSO login fails |
| same gem: `#authorize_options`, `#client` (arity 0), `Rack::OAuth2::Client#access_token!` | PKCE S256 | `pkce_hooks` | boot | IdPs that require PKCE reject the login |
| same gem: `#verify_id_token!`, `#id_token` (private, arity 0) | extra id_token checks (`azp`, `iat`) after the gem's own | `id_token_verification` | boot | tokens for another client that also list ours as audience, or with a future `iat`, are accepted |
| `Users::PasswordLogin` (`mode`, `restricted?`, `none?`, `allowed?`, `bypass?`, `bypass_logins`) | emergency admin extras | `password_login_policy` | rake | no password events, no takeover guard |
| `OpenProject::OmniAuth::Authorization.authorize_user` | refusing SSO takeover of the emergency admin | `sso_authorization_callbacks` | rake | takeover guard off |
| route `/login/internal` → `account#internal_login` | emergency sign-in page | `internal_login_route` | rake | emergency admin cannot sign in from that URL |
| `AccountController#password_authentication` answers 422 on a refused login | `password_login_failed` events | `failed_password_login_status` | rake | no `password_login_failed` events |
| `Setting.protocol`, `Setting.host_name`, `OpenProject::Configuration.rails_relative_url_root` | default redirect URI and post-logout URI | `host_settings` | boot | wrong `redirect_uri`, IdP refuses the login |
| `OmniAuth::FlexibleBuilder` / `FlexibleStrategyClass` | worked around in `Strategy.new` | none (manual review) | manual | — |
| `OpenProject::Plugins::ActsAsOpEngine`, `menu :admin_menu`, `Primer::OpenProject::PageHeader`, layout `no_menu` | plugin registration, admin page UI | none (boot error or admin page) | E2E, manual | plugin does not load, or admin page errors |

## 4. After a successful run

- [ ] Add the major version to `TESTED_MAJOR_VERSIONS` (`lib/oidc_login_core/compatibility.rb`).
- [ ] Update "Supported versions" in the [README](README.md) and the CI matrix.
- [ ] Add a line to the [CHANGELOG](CHANGELOG.md) and to the run log below.
- [ ] If a check failed and you fixed the plugin: release a new plugin version before the OpenProject upgrade.

## Run log

| Date | OpenProject | Plugin | Result |
|---|---|---|---|
| 2026-12-02 | 18.0.0 (image `18.0.0`, Ruby 4.0.10, opf/omniauth-openid-connect `21f27e8`) | 0.1.0 + `host_settings` check | all 25 rake checks and all script steps passed, fresh database. Manual review: Enterprise gating unchanged (`AuthPlugin.providers`), no native PKCE in the gem, `openid_connect` module adds no `/auth` routes, `FlexibleBuilder` still extends the strategy class. Admin page not opened by hand (e2e checks its rows) |
