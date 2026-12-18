"""Dotfile-prefix scope matching (2026-12-05 P0 regression).

``str.lstrip("./")`` strips the character *set* ``{'.', '/'}`` from the leading
edge, so the pattern ``".env"`` collapsed to ``"env"``: nested dotfiles such as
``config/.env`` escaped the user exclude list (fake API keys entered the frozen
snapshot and worker packets) while plain files named ``env`` were wrongly
excluded. The fix strips only a literal leading ``./`` prefix.
"""

import sys
import unittest
from pathlib import Path

SKILL_SCRIPTS = Path(__file__).resolve().parents[2] / "skill" / "scripts"
if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

from auditkit.inventory.rules import ExclusionRules, _glob_matches


class TestDotfilePrefixMatching(unittest.TestCase):

    def test_nested_dotfile_excluded_by_basename_pattern(self):
        rules = ExclusionRules(user_excludes=[".env"])
        excluded, reason = rules.evaluate("config/.env")
        self.assertTrue(excluded, "config/.env must match exclude pattern '.env'")
        self.assertIn("user exclude", reason)

    def test_root_dotfile_excluded_by_dotfile_pattern(self):
        rules = ExclusionRules(user_excludes=[".env"])
        excluded, _ = rules.evaluate(".env")
        self.assertTrue(excluded)

    def test_plain_file_named_env_not_excluded_by_dotfile_pattern(self):
        rules = ExclusionRules(user_excludes=[".env"])
        excluded, reason = rules.evaluate("scripts/env")
        self.assertFalse(excluded, "pattern '.env' must not exclude a file named 'env'")
        self.assertNotIn("user exclude", reason)

    def test_literal_dot_slash_pattern_prefix_still_normalized(self):
        # "./uploads/**" keeps its documented meaning after the fix.
        self.assertTrue(_glob_matches("uploads/a.bin", "./uploads/**"))
        self.assertTrue(_glob_matches("./uploads/a.bin", "uploads/**"))

    def test_include_scope_dotfile_patterns(self):
        rules = ExclusionRules(user_includes=[".github/**/*.yml"], user_excludes=[])
        self.assertTrue(rules._matches_include(".github/workflows/ci.yml"))
        self.assertFalse(rules._matches_include("github/workflows/ci.yml"))

    def test_deep_dotfile_path_unmangled(self):
        rules = ExclusionRules(user_excludes=["**/.secret*"])
        excluded, _ = rules.evaluate("app/config/.secrets.yaml")
        self.assertTrue(excluded)
        excluded, _ = rules.evaluate("app/config/secrets.yaml")
        self.assertFalse(excluded)

    def test_single_star_and_question_mark_do_not_cross_path_segments(self):
        self.assertTrue(_glob_matches("src/main.py", "src/*.py"))
        self.assertFalse(_glob_matches("src/nested/main.py", "src/*.py"))
        self.assertTrue(_glob_matches("src/a.py", "src/?.py"))
        self.assertFalse(_glob_matches("src/ab.py", "src/?.py"))

    def test_recursive_star_matches_zero_or_more_directories(self):
        self.assertTrue(_glob_matches("src/main.py", "src/**/*.py"))
        self.assertTrue(_glob_matches("src/nested/main.py", "src/**/*.py"))

    def test_exclude_scope_does_not_exclude_nested_files_by_accident(self):
        rules = ExclusionRules(user_excludes=["tests/*.py"], include_tests=True)
        excluded, _ = rules.evaluate("tests/unit/deep_test.py")
        self.assertFalse(excluded)


if __name__ == "__main__":
    unittest.main()
