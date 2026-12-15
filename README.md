# OpenProject CE + Keycloak + plugin OIDC (lab)

Ambiente di test locale per un login OIDC custom su **OpenProject Community Edition**:

| Servizio | URL | Credenziali |
|---|---|---|
| OpenProject CE 18 + plugin `openproject-oidc_login` | https://localhost:8443 | solo SSO; admin d'emergenza `admin` / `admin` su https://localhost:8443/login/internal |
| Keycloak 26 (realm `openproject` importato) | https://keycloak.localhost:8443 | `admin` / `admin` |
| Utenti di test Keycloak | — | `alice`/`alice` (op-developers, other-team), `bob`/`bob` (op-managers), `carol`/`carol` (nessun gruppo) |
| Utenti per il load test | — | `loadtest01`…`loadtest10`, password uguale al nome (op-developers) |

Tutto passa da un reverse proxy TLS (nginx, porta 8443); `http://…:8080` fa redirect a https.
OpenProject gira con `OPENPROJECT_HTTPS=true` e il plugin con `OIDC_LOGIN_ALLOW_HTTP=false`, come in produzione.

## Avvio

```bash
docker compose up -d --build      # la prima build/avvio di OpenProject richiede qualche minuto
./scripts/smoke-test.sh           # discovery, plugin caricato, bottone sulla pagina di login
./scripts/e2e-login.sh            # login SSO completo come alice, group sync, logout presso Keycloak, access log
./scripts/e2e-password-login.sh   # login con password spento, admin d'emergenza, log degli accessi con password
```

Al primo avvio il servizio `certs` crea in `./certs` una CA locale e il certificato per `localhost`
e `keycloak.localhost`. **Importa `certs/lab-ca.crt` come CA attendibile** nel browser o nel sistema
(macOS: `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain certs/lab-ca.crt`;
Firefox: Impostazioni → Certificati → Importa). I file restano tra un riavvio e l'altro; cancella `./certs`
per rigenerarli (e reimporta la CA).

Poi su https://localhost:8443/login → **"Continua con Keycloak (dev)"** → login come `alice`.

Atteso:
- utente creato al primo accesso (JIT) e attivato, senza passare dall'auto-registrazione
- gruppi `op-developers` creati in OpenProject e membership assegnata; `other-team` ignorato (non ha prefisso `op-`)
- secondo login: stesso utente (match su `sub` → `oidc_login:<sub>`)
- togli `alice` da `op-developers` in Keycloak → al login successivo viene rimossa dal gruppo
- logout da OpenProject → redirect al logout di Keycloak e ritorno su https://localhost:8443/; il login
  successivo richiede di nuovo le credenziali (sessione Keycloak chiusa)

> `*.localhost` è risolto a 127.0.0.1 da Chrome e Firefox. Se il tuo browser non lo fa, aggiungi
> `127.0.0.1 keycloak.localhost` a `/etc/hosts`.

## Installare il plugin su un'altra istanza

Il plugin è una gem versionata (`plugin/openproject-oidc_login`), rilasciata con un tag `vX.Y.Z`
e il file `.gem` allegato alla release GitHub. Installazione (Docker e pacchetti DEB/RPM),
configurazione e versioni supportate sono nel [README del plugin](plugin/openproject-oidc_login/README.md)
(in inglese); le modifiche nel [CHANGELOG](plugin/openproject-oidc_login/CHANGELOG.md).

## Passare a Microsoft Entra ID

```bash
cp env/entra.env.example env/entra.env     # compila tenant, client id/secret, mappa gruppi
OIDC_ENV_FILE=env/entra.env docker compose up -d openproject
```

Le istruzioni per l'App Registration sono in testa a `env/entra.env.example`. Note su Entra:
- `OIDC_LOGIN_UID_CLAIM=oid`: il `sub` di Entra è diverso per ogni app, `oid` è l'id stabile dell'utente
- il claim `groups` contiene gli **object id** dei gruppi → usa `OIDC_LOGIN_GROUP_MAP`
- oltre ~200 gruppi Entra non mette i gruppi nel token (overage → Graph): il plugin lo logga e lascia invariati i gruppi dell'utente
- logout lato IdP: `post_logout_redirect_uri` (default `https://localhost:8443/`) deve essere tra i redirect URI dell'App Registration

## HTTPS nel lab

```
browser ──https──► proxy nginx :8443 ─┬─ Host localhost           ─► openproject:80 (all-in-one)
                   (alias di rete     └─ Host keycloak.localhost  ─► keycloak:8080 (http interno)
                    keycloak.localhost)
openproject ──https (back-channel: discovery, token, JWKS, userinfo)──► proxy ─► keycloak
```

- certificati: `docker/certs/gen-certs.sh` (servizio one-shot `certs`), CA valida 10 anni, certificato 825 giorni
- OpenProject si fida della CA del lab tramite `SSL_CERT_FILE`/`CURL_CA_BUNDLE=/certs/ca-bundle.pem`
  (CA pubbliche + CA del lab, quindi funziona anche con Entra ID)
- Keycloak: `KC_HOSTNAME=https://keycloak.localhost:8443`, `KC_PROXY_HEADERS=xforwarded`, realm con `sslRequired=external`
- `OPENPROJECT_HSTS=false` **solo nel lab**: l'HSTS vale per tutto l'host `localhost`, porte comprese.
  In produzione lascia il default (`true`)
- in produzione: certificato vero sul proxy, nessun `SSL_CERT_FILE` custom, `OIDC_LOGIN_ALLOW_HTTP=false` (default)

## Come funziona il plugin

```
/login ── bottone (hook view_account_login_auth_provider)
   └─► GET  /oidc_login/start      pagina intermedia: CSP form-action += origin IdP, auto-submit
        └─► POST /auth/oidc_login  middleware OmniAuth del plugin (CSRF, state, nonce, PKCE S256) → redirect IdP
             └─► GET /auth/oidc_login/callback
                  ├─ strategy: code + code_verifier → token, verifica firma id_token (JWKS da discovery), claim
                  └─ core OmniAuthLoginController → Authentication::OmniauthService
                       ├─ trova/crea utente, link AuthProvider "oidc_login"
                       ├─ hook omniauth_user_authorized → GroupSync (solo gruppi "op-*")
                       └─ login sessione OpenProject (id_token conservato in sessione)

/logout ── AccountController#logout: chiude la sessione OpenProject
   └─► perform_post_logout (patch del plugin), solo se la sessione viene da oidc_login
        ├─ end_session_endpoint (discovery, cache 1h, o OIDC_LOGIN_END_SESSION_ENDPOINT)
        │    └─► redirect IdP con id_token_hint, client_id, post_logout_redirect_uri
        └─ nessun endpoint / discovery fallita → logout solo locale (comportamento del core)
```

**Perché non usa `OpenProject::Plugins::AuthPlugin`:** nel core, `AuthPlugin.providers` filtra ogni
provider con `EnterpriseToken.allows_to?(:sso_auth_providers)`. Un plugin registrato lì verrebbe
ignorato in CE. Il plugin monta quindi un proprio middleware OmniAuth e riusa solo la callback e i
servizi di provisioning del core, che non hanno questo controllo. Il codice Enterprise non viene toccato.

### Configurazione (variabili `OIDC_LOGIN_*`)

| Variabile | Default | Note |
|---|---|---|
| `ENABLED` | `false` | attiva il plugin |
| `ISSUER`, `CLIENT_ID`, `CLIENT_SECRET` | — | obbligatori |
| `DISPLAY_NAME` | `Single Sign-On` | testo del bottone |
| `SCOPE` | `openid email profile` | |
| `UID_CLAIM` | `sub` | `oid` per Entra |
| `LOGIN_CLAIM` | `preferred_username` | |
| `EMAIL_CLAIMS` | `email,upn,preferred_username` | primo valorizzato |
| `CLIENT_AUTH_METHOD` | `basic` | `post` = client_secret_post |
| `PKCE` | `true` | PKCE S256 oltre al client secret (vedi sotto); `false` solo per IdP che rifiutano `code_challenge` |
| `PROMPT` | — | es. `select_account`, `login` |
| `GROUP_SYNC` / `GROUP_PREFIX` / `GROUP_CREATE` | `false` / `op-` / `true` | gestisce solo gruppi col prefisso |
| `GROUP_MAP` | — | JSON `{"valore-claim":"nome-gruppo-OP"}` |
| `GROUPS_CLAIM` | `groups` | |
| `REDIRECT_URI` | da host name OP | override se dietro proxy particolare |
| `ADDITIONAL_FORM_ACTION_URLS` | — | origin extra per CSP |
| `LOGOUT_AT_IDP` | `true` | logout RP-initiated presso l'IdP; `false` = solo logout locale |
| `END_SESSION_ENDPOINT` | da discovery | override se la discovery non lo espone |
| `POST_LOGOUT_REDIRECT_URI` | home di OP | va registrato sull'IdP |
| `ALLOW_HTTP` | `false` | **solo dev**: discovery su http |
| `ACCESS_LOG` | `true` | una riga JSON per ogni evento SSO nel log di OpenProject, più la pagina admin (vedi sotto) |
| `RATE_LIMIT` | `true` | limite di richieste per IP sugli endpoint SSO (vedi [Sicurezza del login](#sicurezza-del-login)) |
| `RATE_LIMIT_START` / `RATE_LIMIT_CALLBACK` | `60/60` / `60/60` | richieste / secondi per IP su `/oidc_login/start` + `/auth/oidc_login` e sulla callback |
| `COMPATIBILITY_CHECK` | `disable` | cosa fare all'avvio se il core non è compatibile: `disable`, `strict`, `warn`, `off` (vedi sotto) |

## PKCE

La strategy OIDC inclusa in OpenProject (`opf/omniauth-openid-connect`) non supporta PKCE: lo
aggiunge il plugin (`lib/oidc_login_core/pkce.rb`), metodo S256, sempre insieme al client secret.

- **richiesta:** un `code_verifier` casuale (86 caratteri) va in sessione, il suo `code_challenge`
  nell'URL di autorizzazione (`Strategy#authorize_options`)
- **callback:** il verifier esce dalla sessione (vale per un solo code) ed entra nella richiesta al token
  endpoint. Il plugin estende il client `rack-oauth2` della strategy (`Client#access_token!`, API pubblica)
  invece di riscrivere il metodo privato `access_token` della gem opf

Nel lab il client Keycloak **richiede** PKCE (`pkce.code.challenge.method: S256` nel realm, in console:
Client → Advanced → *Proof Key for Code Exchange Code Challenge Method*). Il realm viene importato solo
quando il container Keycloak è nuovo: su un lab già avviato usa `docker compose up -d --force-recreate keycloak`.
`scripts/e2e-login.sh` controlla che l'URL di autorizzazione contenga il `code_challenge` e che Keycloak
rifiuti la stessa richiesta senza.

Entra ID accetta PKCE anche dalle app *Web* con secret, senza configurazione.

## Access log

Ogni evento SSO scrive una riga nel log di OpenProject (stdout nel container), con il tag
`[oidc_login.access]` seguito da JSON, pronta per un log shipper (Loki, ELK, Datadog, ...):

```
[oidc_login.access] {"event":"login_succeeded","at":"2026-11-28T07:20:22.380Z","provider":"oidc_login","ip":"172.18.0.1","user_agent":"Mozilla/5.0 ...","request_id":"bf3b...","uid":"e91b...","user_id":9,"login":"carol"}
```

| `event` | Livello | Quando |
|---|---|---|
| `login_succeeded` | info | login all'IdP riuscito e utente OpenProject autorizzato (anche prima del 2FA) |
| `login_failed` | warn | errore nel flusso OIDC: `state` mancante o falsificato, CSRF, errore dell'IdP, token o id_token non validi, plugin disattivato (`reason`, `phase`) |
| `login_denied` | warn | login all'IdP riuscito ma OpenProject rifiuta l'utente (bloccato, registrazione disattivata, attributi non validi) |
| `logout` | info | logout di una sessione SSO; `idp: true` se è stata chiusa anche la sessione IdP |
| `user_created` | info | primo login SSO: utente OpenProject creato (JIT) |
| `identity_linked` | info | primo login SSO: identità dell'IdP collegata a un utente già esistente (stesso login o e-mail, invito) |
| `groups_synced` | info | membership dei gruppi gestiti cambiate al login (`added`, `removed`; `created` per i gruppi creati al volo) |
| `rate_limited` | warn | troppe richieste agli endpoint SSO dallo stesso IP (una riga per finestra) |
| `password_login` | info, warn se `break_glass` | accesso con password mentre il login con password è limitato (`provider: password`) |
| `password_login_failed` | warn | accesso con password rifiutato mentre è limitato (vedi sotto) |

Campi comuni: `ip` (rispetta i proxy fidati di Rails), `user_agent` (max 256 caratteri), `request_id`
(lo stesso delle righe di log di Rails). Niente e-mail, token o claim. Una password sbagliata non
arriva a OpenProject: resta nei log/eventi di Keycloak o di Entra.

Gli stessi eventi finiscono anche nella tabella `oidc_login_access_events` e si vedono in
**Amministrazione → Autenticazione → Log accessi SSO** (solo admin), con filtro per evento e login.

| Variabile | Default | Note |
|---|---|---|
| `OIDC_LOGIN_ACCESS_LOG` | `true` | `false` spegne righe di log e tabella |
| `OIDC_LOGIN_ACCESS_LOG_DB` | `true` | `false` = solo righe di log, niente tabella/pagina |
| `OIDC_LOGIN_ACCESS_LOG_RETENTION_DAYS` | `90` | eventi più vecchi cancellati (al massimo una volta l'ora); `0` = tieni tutto |

La tabella arriva con una migration del plugin. Su un database esistente la applica
`rake db:migrate` (l'immagine Docker all-in-one lo esegue a ogni avvio). Su un database nuovo
OpenProject carica solo lo schema del core (`db:schema:load`): il plugin aggancia quel task e
applica subito le proprie migration, così il seed del primo avvio non si ferma.

## Sicurezza del login

Cosa protegge il flusso SSO, i test di sicurezza e i risultati dell'ultima esecuzione sono in
[`SECURITY.md`](plugin/openproject-oidc_login/SECURITY.md) (in inglese). In breve:

- **state, nonce, PKCE, firma e claim dell'id_token** li controllano la strategy opf e le gem OIDC
  incluse in OpenProject. Il plugin aggiunge due controlli che le gem non fanno: `azp` deve essere il
  nostro client (obbligatorio se il token ha più audience) e `iat` non può essere nel futuro (oltre 60 s)
- **CSRF:** `/auth/oidc_login` accetta solo POST con token CSRF di Rails; la callback è protetta dallo `state`
- **rate limit per IP** su `/oidc_login/start`, `/auth/oidc_login` (60 al minuto) e sulla callback (60 al minuto):
  oltre il limite risponde 429 con `Retry-After` e scrive `rate_limited` nell'access log. Contatori in
  `Rails.cache` (memcached nell'immagine all-in-one, condiviso tra i worker); se la cache non risponde
  la richiesta passa. Con molti utenti dietro lo stesso IP (NAT, proxy) alza i limiti. Non sostituisce la
  protezione brute force dell'IdP: la password si inserisce lì
- **audit:** oltre a login, errori e logout, l'access log registra la creazione degli utenti (`user_created`),
  il collegamento a utenti esistenti (`identity_linked`) e i gruppi creati (`groups_synced` → `created`)

Test:

```bash
./scripts/e2e-security.sh   # contro il lab: CSRF, state, login CSRF, replay di callback e code, audit, rate limit
docker compose cp plugin/openproject-oidc_login/test/callback_security_test.rb openproject:/tmp/
docker compose exec openproject bash -lc \
  'cd /app && bundle exec ruby -Ivendor/plugins/openproject-oidc_login/lib /tmp/callback_security_test.rb'
```

Il secondo esegue nel container, sulle gem OIDC di quella versione di OpenProject, 22 casi con un IdP
finto: state, nonce, token ripetuti o manomessi, `alg: none`, chiave sbagliata, issuer, audience, `azp`,
`exp`, `iat`. `e2e-security.sh` riempie il limite di `/oidc_login/start` e poi aspetta la fine della
finestra (fino a 60 s); `E2E_SKIP_RATE_LIMIT=1` salta quella parte.

## Login con password spento e admin d'emergenza

Il lab parte **solo SSO**: nessuno entra con la password, tranne gli account d'emergenza (break-glass).
È una funzione del core di OpenProject 18, disponibile anche in CE; la pagina admin per configurarla
è Enterprise, quindi in CE si imposta con le variabili d'ambiente:

```yaml
OPENPROJECT_PASSWORD__LOGIN: none                     # all | except_sso | none
OPENPROJECT_PASSWORD__LOGIN__BYPASS__LOGINS: "admin"  # account d'emergenza, separati da spazi
```

| `PASSWORD__LOGIN` | Chi entra con la password |
|---|---|
| `all` (default) | tutti |
| `except_sso` | chi non ha mai fatto login SSO (gli account locali), più gli account d'emergenza |
| `none` | solo gli account d'emergenza |

Con `none` la pagina `/login` mostra solo il bottone SSO. L'admin d'emergenza entra da
**https://localhost:8443/login/internal** (`admin` / `admin` nel lab, cambio password al primo accesso).
`OPENPROJECT_PASSWORD__LOGIN__BYPASS__PRINCIPAL__IDS` accetta anche id di utenti o gruppi.
Per riavere il login con password nel lab: `OPENPROJECT_PASSWORD_LOGIN=all docker compose up -d`.
Nel lab la lista d'emergenza contiene anche `e2e-breakglass`, un admin di test che
`scripts/e2e-password-login.sh` crea con una password casuale e blocca di nuovo alla fine.

Cosa aggiunge il plugin (il comportamento del core non cambia):

- **access log:** con il login con password limitato, ogni accesso con password scrive `password_login`
  (`break_glass: true` e livello warn per gli account d'emergenza) e ogni tentativo rifiutato
  `password_login_failed` (login solo se l'utente esiste, `locked`). Finiscono anche nella pagina admin
- **niente takeover via SSO:** il core collega un'identità SSO a un utente esistente con lo stesso login
  (`oauth_allow_remapping_of_existing_users`, attivo di default). Un utente `admin` sull'IdP diventerebbe
  così l'admin d'emergenza. Il plugin rifiuta quel login (`login_denied`, `reason: break_glass_account`);
  un'identità già collegata all'account resta valida
- **avvisi:** all'avvio e in `rake openproject_oidc_login:check` se nessun admin attivo può entrare con la
  password, se un login d'emergenza non esiste, o se con `none` il plugin SSO è spento (resta solo l'emergenza)

In produzione:

- usa un account d'emergenza dedicato (es. `breakglass`), admin, con password lunga in un vault, senza
  collegamento SSO; tienilo fuori dall'IdP
- con `none` il plugin disattivato dal controllo di compatibilità lascia entrare **solo** l'admin d'emergenza:
  è voluto, ma prova l'accesso d'emergenza dopo ogni upgrade
- il blocco anti brute force del core (`brute_force_block_after_failed_logins`) vale anche per l'admin
  d'emergenza: chi conosce il suo login può bloccarlo per qualche minuto. Gli eventi `password_login_failed`
  lo rendono visibile
- `/login/internal` è raggiungibile da chiunque: se puoi, limitalo per IP sul reverse proxy

## Test

```bash
cd plugin/openproject-oidc_login
for t in test/*_test.rb; do ruby -Ilib "$t"; done   # unit test: config, logout, compatibility check, access log, password login, rate limit
```

Contro il lab avviato (`docker compose up -d --build`):

```bash
docker compose exec openproject bash -lc 'cd /app && bundle exec rake openproject_oidc_login:check'
./scripts/smoke-test.sh
./scripts/e2e-login.sh
./scripts/e2e-password-login.sh
./scripts/e2e-security.sh
```

La CI (`.github/workflows/compatibility.yml`) fa le stesse cose su OpenProject `18` (ultima 18.x stabile) e `dev`
(nightly) a ogni push/PR e ogni lunedì. Un errore su `dev` non blocca il merge: è il preavviso
che la prossima release del core romperà il plugin.

## Load test (Gatling)

Un piccolo load test in [`loadtest/`](loadtest) (Gatling, Java, Maven wrapper incluso: serve solo un JDK 17+).
Di default punta al lab locale; URL, utenti e carico si cambiano con variabili d'ambiente,
quindi gira anche contro un altro ambiente (staging, collaudo, ...).

```bash
cd loadtest
./mvnw gatling:test                                  # lab locale: 5 utenti per scenario in 10 s
LOADTEST_USERS=50 LOADTEST_RAMP_SECONDS=60 ./mvnw gatling:test
```

Il report HTML finisce in `loadtest/target/gatling/<simulazione>-<data>/index.html`. Il comando esce con
errore se le asserzioni falliscono (richieste fallite oltre la soglia o p95 troppo alto), quindi va bene anche in CI.

| Scenario | Cosa fa | Serve |
|---|---|---|
| `public` | pagina `/login` (con il bottone SSO) e `/oidc_login/start` | niente |
| `sso` | login SSO completo come un browser: start page e CSRF, redirect all'IdP (PKCE), form di login dell'IdP, callback, `api/v3/users/me` (verifica l'utente), `/my/page`, API progetti e work package, logout presso l'IdP | utenti dell'IdP; il form deve essere quello di **Keycloak** (`#kc-form-login`) |
| `api` | API v3 con API key (`apikey:<chiave>` in basic auth): utente, progetti, work package | `LOADTEST_API_KEY` |

| Variabile | Default | Note |
|---|---|---|
| `LOADTEST_BASE_URL` | `https://localhost:8443` | URL di OpenProject |
| `LOADTEST_SCENARIOS` | `public,sso` | separati da virgola: `public`, `sso`, `api` |
| `LOADTEST_USERS` | `5` | utenti virtuali **per scenario**; ognuno esegue lo scenario una volta |
| `LOADTEST_RAMP_SECONDS` | `10` | durata della rampa in cui arrivano gli utenti |
| `LOADTEST_SSO_USERS` | `loadtest01:loadtest01,…,loadtest10:loadtest10` | `utente:password` dell'IdP, usati a turno. Servono **almeno tanti account quanti utenti virtuali `sso` contemporanei** (vedi sotto) |
| `LOADTEST_API_KEY` | — | API key di un utente OpenProject (*Account → Token di accesso → API*) |
| `LOADTEST_HOST_ALIASES` | `keycloak.localhost=127.0.0.1` | `host=ip`, come `/etc/hosts`, solo per Gatling. Nel lab `keycloak.localhost` può non risolversi sul tuo host; per un ambiente vero non serve (non fa niente se il nome non compare) |
| `LOADTEST_MAX_FAILED_PCT` | `0` | asserzione: % massima di richieste fallite |
| `LOADTEST_MAX_P95_MS` | `5000` | asserzione: 95° percentile dei tempi di risposta, in ms |

Le stesse impostazioni valgono anche come system property (`./mvnw gatling:test -DLOADTEST_USERS=20`).
Gatling non verifica i certificati TLS, quindi la CA del lab non va importata da nessuna parte.

Contro un altro ambiente:

```bash
# OpenProject con Keycloak: utenti di test creati apposta sull'IdP
LOADTEST_BASE_URL=https://openproject.staging.example.com \
LOADTEST_SSO_USERS='lt-user1:secret1,lt-user2:secret2' \
LOADTEST_USERS=20 LOADTEST_RAMP_SECONDS=60 ./mvnw gatling:test

# Entra ID (o un IdP con MFA): il form di login non è automatizzabile, usa pagine pubbliche + API key
LOADTEST_BASE_URL=https://openproject.example.com LOADTEST_SCENARIOS=public,api \
LOADTEST_API_KEY=... ./mvnw gatling:test
```

Da sapere prima di lanciarlo fuori dal lab:
- il logout di OpenProject chiude **tutte** le sessioni dell'utente (`drop_old_sessions_on_logout`, attivo di
  default): due utenti virtuali che usano lo stesso account nello stesso momento si buttano fuori a vicenda
  (401 sulle API). Il test avvisa all'avvio se `LOADTEST_USERS` supera gli account disponibili. Nel lab ci sono
  `loadtest01`…`loadtest10` (password uguale al nome, gruppo `op-developers`)
- ogni utente virtuale dello scenario `sso` fa un login vero: crea una sessione sull'IdP e su OpenProject,
  una riga `login_succeeded` + `logout` nell'access log (con user agent `openproject-oidc-lab-loadtest (Gatling)`,
  così si filtrano) e, al primo accesso, l'utente OpenProject (JIT)
- usa utenti di test dedicati: con molti login in poco tempo la protezione brute force dell'IdP
  (in Keycloak *Brute Force Detection*) può bloccarli; i login falliti la fanno scattare prima
- l'API key si attiva in *Amministrazione → API e webhook → API* ("Abilita token di accesso API REST")
- avvisa chi gestisce l'ambiente: anche un test piccolo si vede nei log e nelle metriche
- `GATLING_HTTP_LOG=DEBUG` stampa le richieste fallite con la risposta, `TRACE` tutte

## Cosa manca (TODO prima di andare in produzione)

- ~~**Logout lato IdP (RP-initiated)**~~: fatto (MSL-54). Manca il back-channel logout (logout avviato dall'IdP)
- **Direct login** (`omniauth_direct_login_provider`): il core cerca i provider in `AuthPlugin` → serve un redirect custom
- ~~**Disattivazione login con password**~~: fatto (MSL-57), vedi sopra
- **Overage dei gruppi Entra** via Microsoft Graph
- ~~Audit log~~: fatto (access log, vedi sopra)
- ~~Hardening: rate limiting, test di sicurezza sul flusso~~: fatto (MSL-60), vedi [Sicurezza del login](#sicurezza-del-login)

## Rischio di upgrade

Il plugin si appoggia su API interne del core, quindi ogni release di OpenProject può romperlo.
Per non scoprirlo al primo login fallito:

- **All'avvio** il plugin verifica classi, metodi (con arità) e route del core da cui dipende.
  Se qualcosa manca, con `OIDC_LOGIN_COMPATIBILITY_CHECK=disable` (default) logga un errore e
  si disattiva: niente bottone SSO, niente patch, il login con password continua a funzionare.
  `strict` blocca l'avvio (per CI/staging), `warn` logga e lascia il plugin attivo, `off` salta il controllo.
- **`rake openproject_oidc_login:check`** esegue gli stessi controlli più quelli sul sorgente del
  core (chiamate degli hook, parametri dei servizi gruppi, traduzioni, controller Stimulus) ed
  esce con errore se uno fallisce. Lancialo sulla nuova versione (es. in staging) prima di aggiornare la produzione.
- **La CI** lo esegue su `18` e `dev`, poi fa smoke test e login end-to-end contro Keycloak.

- **Checklist di upgrade:** [`UPGRADE_CHECKLIST.md`](plugin/openproject-oidc_login/UPGRADE_CHECKLIST.md)
  (in inglese) elenca ogni API del core, il controllo che la copre e cosa si rompe se cambia, più la revisione
  manuale della release. `./scripts/upgrade-check.sh <versione>` (es. `18.0.0`, `19-rc`, `dev`) ne esegue la parte
  automatica: build del lab su quella versione, rake, smoke test, e2e SSO ed e2e admin d'emergenza, con riepilogo.

I controlli sono in `lib/oidc_login_core/compatibility.rb` e coprono:
- route `/auth/:provider/callback` → `OmniAuthLoginController#callback`
- `Authentication::OmniauthService`, `PluginAuthProvider`, `UserAuthProviderLink.with_identity_url`
- hook `view_account_login_auth_provider`, `omniauth_user_authorized` (con `controller` nel context) e `user_logged_in`
- `AccountController#perform_post_logout(prev_session, prev_user)` e `Users::LoginService#default_retained_keys`
  (metodi privati, patchati con `prepend` per il logout RP-initiated)
- `Groups::CreateService`, `Groups::UpdateService` (`add_user_ids` / `remove_user_ids`)
- solo rake/CI, senza spegnere l'SSO se falliscono: `Users::PasswordLogin` (`mode`, `restricted?`, `allowed?`,
  `bypass?`, `bypass_logins`), `OpenProject::OmniAuth::Authorization.authorize_user`, route `/login/internal`,
  hook `user_logged_in` con `user`/`request`, risposta 422 di `AccountController#password_authentication`.
  Se il core li cambia smettono solo gli extra del login d'emergenza (eventi, blocco takeover)
- `append_content_security_policy_directives`, controller Stimulus `omniauth-direct-login`
- `Setting.protocol`, `Setting.host_name`, `OpenProject::Configuration.rails_relative_url_root` (redirect URI)
- gem `opf/omniauth-openid-connect`
- PKCE: `OmniAuth::Strategies::OpenIDConnect#authorize_options` e `#client` (arità 0), `Rack::OAuth2::Client#access_token!`.
  Se la strategy smettesse di chiamarli, il client Keycloak del lab (che richiede PKCE) farebbe fallire l'e2e in CI
- `OmniAuth::FlexibleBuilder` / `FlexibleStrategyClass` (modulo `auth_plugins`): estende `OmniAuth::Strategies::OpenIDConnect`
  e quindi anche la nostra sottoclasse; `OidcLoginCore::Strategy.new` lo aggira (vedi commento nel codice)

Scritto sul codice sorgente di OpenProject `dev` del 27/11/2026, verificato su OpenProject 18.0.0 il 02/12/2026.
