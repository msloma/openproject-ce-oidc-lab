# frozen_string_literal: true

# Keeps UPGRADE_CHECKLIST.md in step with the compatibility checks:
#   ruby -Ilib test/upgrade_checklist_test.rb
# Every check the code runs must be listed (by name) in the checklist's API table,
# and the table must not list checks that no longer exist.
require "minitest/autorun"
require "tmpdir"
require "fileutils"
require_relative "../lib/oidc_login_core/config"
require_relative "../lib/oidc_login_core/logout"
require_relative "../lib/oidc_login_core/compatibility"

class UpgradeChecklistTest < Minitest::Test
  C = OidcLoginCore::Compatibility
  CHECKLIST = File.expand_path("../UPGRADE_CHECKLIST.md", __dir__)

  def code_check_names
    Dir.mktmpdir do |root|
      # frontend checks are only built when core frontend sources are present
      FileUtils.mkdir_p(File.join(root, "frontend", "src"))
      checks = C.runtime_checks +
               C.route_checks(recognize: nil) +
               C.password_login_checks(recognize: nil) +
               C.i18n_checks(exists: nil) +
               C.source_checks(root)
      checks.map(&:name)
    end
  end

  # Names in backticks in the "Check" column (third) of the API table.
  def checklist_check_names
    File.readlines(CHECKLIST, encoding: "UTF-8").filter_map do |line|
      cells = line.split("|").map(&:strip)
      next unless line.start_with?("|") && cells.size > 4

      cells[3].scan(/`([a-z_]+)`/).flatten
    end.flatten.uniq
  end

  def test_every_check_is_in_the_checklist
    missing = code_check_names - checklist_check_names
    assert_empty missing, "add these checks to the table in UPGRADE_CHECKLIST.md"
  end

  def test_checklist_lists_only_existing_checks
    stale = checklist_check_names - code_check_names
    assert_empty stale, "these checks are in UPGRADE_CHECKLIST.md but not in the code"
  end

  def test_check_names_are_unique
    names = code_check_names
    assert_equal names.uniq, names
  end
end
