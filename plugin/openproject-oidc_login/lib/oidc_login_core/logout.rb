# frozen_string_literal: true

require "uri"

module OidcLoginCore
  # RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0).
  #
  # After OpenProject has ended its own session, the browser is sent to the IdP's
  # end_session_endpoint so the IdP session ends too. When the IdP does not
  # advertise an end_session_endpoint (or discovery fails) the caller falls back
  # to the normal local-only logout.
  #
  # Plain Ruby (no Rails) so it can be unit-tested: see test/logout_test.rb.
  module Logout
    # Session key holding the raw id_token of the current OIDC login, used as
    # id_token_hint. Retained across the login session reset, see
    # OpenProject::OidcLogin::Patches::LoginServicePatch.
    SESSION_KEY = "oidc_login.id_token"

    module_function

    # URL to redirect the browser to after the local logout, or nil for a
    # local-only logout.
    #
    #   provider:  session[:omniauth_provider] of the session being logged out
    #   id_token:  raw id_token stored at login (may be nil)
    #   discover:  callable returning the end_session_endpoint from discovery
    #              (only called when no OIDC_LOGIN_END_SESSION_ENDPOINT override)
    #   post_logout_redirect_uri: where the IdP sends the user back to
    def redirect_url(provider:, id_token:, post_logout_redirect_uri:, discover:, env: ENV)
      return unless Config.enabled?(env:) && Config.logout_at_idp?(env:)
      return unless provider.to_s == Config::SLUG

      endpoint = Config.end_session_endpoint(env:) || discover.call
      return if endpoint.nil? || endpoint.to_s.strip.empty?

      end_session_url(endpoint:, id_token:, client_id: Config.client_id(env:), post_logout_redirect_uri:)
    end

    # end_session_endpoint + id_token_hint, client_id, post_logout_redirect_uri.
    # client_id is sent too: Keycloak requires it (or id_token_hint) together with
    # post_logout_redirect_uri, and it lets the IdP validate the redirect URI when
    # the id_token is missing. Existing query parameters of the endpoint are kept.
    def end_session_url(endpoint:, id_token:, client_id:, post_logout_redirect_uri:)
      uri = URI.parse(endpoint.to_s.strip)
      return unless %w[http https].include?(uri.scheme) && uri.host

      params = URI.decode_www_form(uri.query.to_s)
      params.reject! { |key, _| %w[id_token_hint client_id post_logout_redirect_uri].include?(key) }
      params << ["id_token_hint", id_token.to_s] unless id_token.to_s.empty?
      params << ["client_id", client_id.to_s] unless client_id.to_s.empty?
      params << ["post_logout_redirect_uri", post_logout_redirect_uri.to_s] unless post_logout_redirect_uri.to_s.empty?

      uri.query = params.empty? ? nil : URI.encode_www_form(params)
      uri.to_s
    rescue URI::InvalidURIError
      nil
    end
  end
end
