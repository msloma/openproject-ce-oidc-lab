package oidclab;

import static io.gatling.javaapi.core.CoreDsl.*;
import static io.gatling.javaapi.http.HttpDsl.*;

import io.gatling.javaapi.core.*;
import io.gatling.javaapi.http.*;
import java.util.*;
import java.util.function.Function;

/**
 * Small load test for OpenProject + openproject-oidc_login.
 *
 * <p>Every setting is read from a system property ({@code -DLOADTEST_BASE_URL=...}) or, if that is
 * not set, from the environment variable with the same name. The defaults target the local lab
 * (docker compose up -d). See "Load test (Gatling)" in the README.
 *
 * <ul>
 *   <li>{@code public}: anonymous login page and SSO start page (no credentials needed)
 *   <li>{@code sso}: full SSO login through the IdP's HTML login form (Keycloak), a few pages and API
 *       calls with the session, logout (RP-initiated, back to the IdP)
 *   <li>{@code api}: API v3 with an API key (basic auth {@code apikey:<key>}), no IdP involved
 * </ul>
 */
public class OidcLabSimulation extends Simulation {

  // ---- configuration -------------------------------------------------------------------------

  static String conf(String name, String fallback) {
    String value = System.getProperty(name);
    if (value == null || value.isBlank()) value = System.getenv(name);
    return value == null || value.isBlank() ? fallback : value.trim();
  }

  static int confInt(String name, int fallback) {
    return Integer.parseInt(conf(name, Integer.toString(fallback)));
  }

  static final String BASE_URL = conf("LOADTEST_BASE_URL", "https://localhost:8443").replaceAll("/+$", "");
  static final Set<String> SCENARIOS =
      new LinkedHashSet<>(Arrays.asList(conf("LOADTEST_SCENARIOS", "public,sso").toLowerCase().split("\\s*,\\s*")));
  /**
   * user:password pairs, comma separated. Each virtual user takes the next one (circular). Default: the
   * lab's loadtest01..loadtest10 (password = user name).
   */
  static final String SSO_USERS =
      conf(
          "LOADTEST_SSO_USERS",
          String.join(
              ",",
              java.util.stream.IntStream.rangeClosed(1, 10)
                  .mapToObj(i -> String.format("loadtest%02d:loadtest%02d", i, i))
                  .toList()));
  static final String API_KEY = conf("LOADTEST_API_KEY", "");
  /** host=ip pairs, comma separated. The lab's IdP name keycloak.localhost may not resolve on the host. */
  static final String HOST_ALIASES = conf("LOADTEST_HOST_ALIASES", "keycloak.localhost=127.0.0.1");
  static final int USERS = confInt("LOADTEST_USERS", 5);
  static final int RAMP_SECONDS = confInt("LOADTEST_RAMP_SECONDS", 10);
  static final int MAX_FAILED_PCT = confInt("LOADTEST_MAX_FAILED_PCT", 0);
  static final int MAX_P95_MS = confInt("LOADTEST_MAX_P95_MS", 5000);

  // ---- protocol ------------------------------------------------------------------------------

  static Map<String, List<String>> hostAliases() {
    Map<String, List<String>> aliases = new HashMap<>();
    for (String pair : HOST_ALIASES.split(",")) {
      String[] kv = pair.trim().split("=", 2);
      if (kv.length == 2 && !kv[0].isBlank()) aliases.put(kv[0].trim(), List.of(kv[1].trim()));
    }
    return aliases;
  }

  // TLS: Gatling does not verify certificates by default, so the lab CA needs no setup.
  final HttpProtocolBuilder httpProtocol =
      http.baseUrl(BASE_URL)
          .hostNameAliases(hostAliases())
          .acceptHeader("text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
          .acceptLanguageHeader("it,en;q=0.8")
          // shows up as user_agent in the plugin's access log
          .userAgentHeader("openproject-oidc-lab-loadtest (Gatling)");

  /** OpenProject accepts session-authenticated API calls only with this header. */
  static final Map<String, String> XHR = Map.of("X-Requested-With", "XMLHttpRequest");

  // ---- scenarios -----------------------------------------------------------------------------

  static final ScenarioBuilder publicPages =
      scenario("public")
          .exec(http("login page").get("/login").check(status().is(200), substring("auth-provider-oidc_login")))
          .pause(1)
          .exec(
              http("SSO start page")
                  .get("/oidc_login/start")
                  .check(status().is(200), css("#oidc-login-start-form").exists()));

  static Iterator<Map<String, Object>> ssoUserFeeder() {
    List<Map<String, Object>> users = new ArrayList<>();
    for (String pair : SSO_USERS.split(",")) {
      String[] up = pair.trim().split(":", 2);
      if (up.length == 2) users.add(Map.of("username", up[0], "password", up[1]));
    }
    if (users.isEmpty()) throw new IllegalArgumentException("LOADTEST_SSO_USERS has no user:password pair");
    // OpenProject's logout drops *all* sessions of the user (drop_old_sessions_on_logout, default on):
    // two virtual users sharing an account at the same time log each other out (401 on the API).
    if (SCENARIOS.contains("sso") && USERS > users.size())
      System.out.printf(
          "WARNING: %d sso virtual users but only %d accounts in LOADTEST_SSO_USERS: virtual users that"
              + " share an account at the same time log each other out%n",
          USERS, users.size());
    return new Iterator<>() {
      int next = 0;

      public boolean hasNext() {
        return true;
      }

      public Map<String, Object> next() {
        return users.get(next++ % users.size());
      }
    };
  }

  static final ScenarioBuilder ssoLogin =
      scenario("sso")
          .feed(ssoUserFeeder())
          .exec(
              http("SSO start page")
                  .get("/oidc_login/start")
                  // the page also has the header's /login form: take the start form's token
                  .check(css("#oidc-login-start-form input[name='authenticity_token']", "value").saveAs("csrf")))
          .exec(
              // POST /auth/oidc_login -> 302 to the IdP authorize endpoint -> IdP login form
              http("SSO request -> IdP login form")
                  .post("/auth/oidc_login")
                  .formParam("authenticity_token", "#{csrf}")
                  .check(status().is(200), css("#kc-form-login", "action").saveAs("idpLoginAction")))
          .pause(1, 3)
          .exec(
              // IdP -> 302 /auth/oidc_login/callback -> token exchange (PKCE) -> OpenProject session
              http("IdP credentials -> callback -> OpenProject")
                  .post("#{idpLoginAction}")
                  .formParam("username", "#{username}")
                  .formParam("password", "#{password}")
                  .formParam("credentialId", "")
                  .check(status().is(200), currentLocation().transform(url -> url.startsWith(BASE_URL)).is(true)))
          .exec(
              http("API users/me")
                  .get("/api/v3/users/me")
                  .headers(XHR)
                  .check(status().is(200), jsonPath("$.login").isEL("#{username}")))
          .pause(1, 3)
          .exec(http("my page").get("/my/page").check(status().is(200)))
          .exec(http("API projects").get("/api/v3/projects").headers(XHR).check(status().is(200)))
          .pause(1, 3)
          .exec(
              http("API work packages")
                  .get("/api/v3/work_packages?pageSize=20")
                  .headers(XHR)
                  .check(status().is(200)))
          .pause(1)
          // RP-initiated logout: OpenProject -> IdP end_session_endpoint -> back to OpenProject
          .exec(http("logout (OpenProject + IdP)").get("/logout").check(status().is(200)));

  static final ScenarioBuilder api =
      scenario("api")
          .exec(
              http("API key users/me")
                  .get("/api/v3/users/me")
                  .basicAuth("apikey", API_KEY)
                  .check(status().is(200), jsonPath("$._type").is("User")))
          .pause(1, 2)
          .exec(http("API key projects").get("/api/v3/projects").basicAuth("apikey", API_KEY).check(status().is(200)))
          .pause(1, 2)
          .exec(
              http("API key work packages")
                  .get("/api/v3/work_packages?pageSize=20")
                  .basicAuth("apikey", API_KEY)
                  .check(status().is(200)));

  // ---- injection -----------------------------------------------------------------------------

  {
    Map<String, ScenarioBuilder> available = Map.of("public", publicPages, "sso", ssoLogin, "api", api);
    Function<ScenarioBuilder, PopulationBuilder> load =
        s -> s.injectOpen(rampUsers(USERS).during(RAMP_SECONDS));

    List<PopulationBuilder> populations = new ArrayList<>();
    for (String name : SCENARIOS) {
      ScenarioBuilder s = available.get(name);
      if (s == null) throw new IllegalArgumentException("unknown scenario '" + name + "' (public, sso, api)");
      if (name.equals("api") && API_KEY.isEmpty())
        throw new IllegalArgumentException("scenario 'api' needs LOADTEST_API_KEY");
      populations.add(load.apply(s));
    }
    if (populations.isEmpty()) throw new IllegalArgumentException("LOADTEST_SCENARIOS is empty");

    System.out.printf(
        "Load test against %s: scenarios %s, %d users each over %ds%n", BASE_URL, SCENARIOS, USERS, RAMP_SECONDS);

    setUp(populations)
        .protocols(httpProtocol)
        .assertions(
            global().failedRequests().percent().lte((double) MAX_FAILED_PCT),
            global().responseTime().percentile(95.0).lt(MAX_P95_MS));
  }
}
