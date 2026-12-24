"""Pinned tests for the STRONG_SIGNAL_CATEGORY_MARKERS word list.

2026-12-23 append-only tuning batch (STRONG-SIGNAL-CO-OCCURRENCE analysis
over 10 real campaigns): 12 security-domain words added to the existing 8.
Guards:
- the original 8 words are still present verbatim (append-only discipline:
  holdout isolation forbids deleting or rewriting earlier entries);
- every newly admitted word is present and actually classifies a matching
  unexamined-category declaration as strong-signal;
- the mechanism stays substring-based (documented behavior: extra substring
  matches such as "trace" -> "race" only enlarge the disclosure surface,
  which is a D3b residual disclosure and never blocks terminal convergence).
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
SKILL_SCRIPTS = ROOT_DIR / "skill" / "scripts"
if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

from auditkit.app.service import AuditService  # noqa: E402

ORIGINAL_EIGHT = (
    "auth",
    "permission",
    "token",
    "secret",
    "credential",
    "password",
    "crypt",
    "verif",
)

TIER1_FOUR = ("injection", "deserial", "overflow", "traversal")
TIER2_EIGHT = (
    "race",
    "xxe",
    "privilege",
    "xss",
    "csrf",
    "redos",
    "spoof",
    "symlink",
)


class TestStrongSignalWordList(unittest.TestCase):
    def test_original_eight_untouched(self):
        for word in ORIGINAL_EIGHT:
            self.assertIn(
                word, AuditService.STRONG_SIGNAL_CATEGORY_MARKERS,
                f"append-only violation: original marker {word!r} missing",
            )

    def test_tier1_and_tier2_appended(self):
        for word in TIER1_FOUR + TIER2_EIGHT:
            self.assertIn(
                word, AuditService.STRONG_SIGNAL_CATEGORY_MARKERS,
                f"admitted marker {word!r} missing from word list",
            )
        self.assertEqual(
            len(AuditService.STRONG_SIGNAL_CATEGORY_MARKERS), 20,
            "word list must stay exactly 8 original + 12 appended",
        )

    def test_new_words_classify_declarations_strong(self):
        classify = AuditService._is_strong_signal_unexamined
        declarations = {
            "injection": "sql injection surface unexamined",
            "deserial": "deserialization entrypoints unexamined",
            "overflow": "integer overflow paths unexamined",
            "traversal": "path traversal coverage unexamined",
            "race": "race conditions unexamined",
            "xxe": "xml parser xxe exposure unexamined",
            "privilege": "privilege escalation chains unexamined",
            "xss": "xss sinks in templates unexamined",
            "csrf": "csrf protections unexamined",
            "redos": "regex complexity redos unexamined",
            "spoof": "origin spoof possibilities unexamined",
            "symlink": "symlink following behavior unexamined",
        }
        for word, declaration in declarations.items():
            self.assertTrue(
                classify(declaration),
                f"declaration naming {word!r} must classify strong-signal",
            )

    def test_non_security_category_stays_ordinary(self):
        classify = AuditService._is_strong_signal_unexamined
        self.assertFalse(classify("logging verbosity unexamined"))
        self.assertFalse(classify("naming conventions unexamined"))


if __name__ == "__main__":
    unittest.main()
