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

    failed = compat.failures(results)
    if failed.empty?
      puts "All #{results.size} checks passed."
    else
      abort "#{failed.size} of #{results.size} checks failed. Do not deploy this plugin version on this OpenProject version."
    end
  end
end
