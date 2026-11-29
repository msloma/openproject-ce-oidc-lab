# frozen_string_literal: true

namespace :openproject_oidc_login do
  desc "Check that this OpenProject version still provides the core internals the OIDC login plugin uses"
  task check: :environment do
    checker = OpenProject::OidcLogin::CompatibilityCheck
    compat = OidcLoginCore::Compatibility

    puts "openproject-oidc_login compatibility check against OpenProject #{checker.core_version}"
    warning = compat.version_warning(checker.core_version)
    puts "WARN #{warning}" if warning

    results = checker.full_report
    results.each { |result| puts result }

    puts "Password login (informational):"
    OpenProject::OidcLogin::BreakGlass.report_lines.each { |line| puts "  #{line}" }

    failed = compat.failures(results)
    if failed.empty?
      puts "All #{results.size} checks passed."
    else
      abort "#{failed.size} of #{results.size} checks failed. Do not deploy this plugin version on this OpenProject version."
    end
  end
end

# A fresh database gets the core schema with db:schema:load (OpenProject's docker
# image and packaged installers do this on first start), which records only core
# migrations. db:seed then aborts on this plugin's pending migrations. Apply them
# right after the schema load so a first start works without a manual db:migrate.
if Rake::Task.task_defined?("db:schema:load")
  Rake::Task["db:schema:load"].enhance do
    puts "openproject-oidc_login: applying plugin migrations after schema load"
    ActiveRecord::Tasks::DatabaseTasks.migrate
  end
end
