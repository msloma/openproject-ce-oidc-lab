# frozen_string_literal: true

module OidcLogin
  # Administration > Authentication > SSO access log.
  class AccessEventsController < ::ApplicationController
    include PaginationHelper

    before_action :require_admin

    layout "admin"
    menu_item :oidc_login_access_events

    def index
      @event = params[:event].presence_in(AccessEvent::EVENTS)
      @login = params[:login].to_s.strip.presence

      scope = AccessEvent.newest_first
      scope = scope.where(event: @event) if @event
      scope = scope.where("LOWER(login) = ?", @login.downcase) if @login

      @events = scope.page(page_param).per_page(per_page_param)
      @retention_days = OpenProject::OidcLogin::AccessEventSink.retention_days
    end
  end
end
