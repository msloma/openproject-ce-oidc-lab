# OpenProject Community Edition + openproject-oidc_login plugin.
# Pattern from the official docs ("OpenProject plugins" in the Docker installation guide).
ARG OPENPROJECT_VERSION=18-rc
FROM openproject/openproject:${OPENPROJECT_VERSION}

COPY plugin/openproject-oidc_login /app/vendor/plugins/openproject-oidc_login
COPY docker/Gemfile.plugins /app/

RUN bundle config unset deployment && bundle install && bundle config set deployment 'true'

# The plugin ships no frontend assets, but the official recipe re-runs the
# precompilation after changing the bundle. Keep it unless you know you can skip it.
RUN ./docker/prod/setup/precompile-assets.sh
