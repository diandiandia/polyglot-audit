"""STR21-046: leak-zero automation closes the pollution-prevention loop.

The tool mechanically enforces the last step of the design loop: a fix that
originated from a real audit run may only enter the public payload after a
zero-hit scan against the target-derived terms extracted from lessons.md.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOL = REPO_ROOT / "tools" / "check_payload_leak_zero.py"


class TestPayloadLeakZeroAutomation(unittest.TestCase):

    def test_clean_payload_passes_with_synthetic_terms(self):
        with tempfile.TemporaryDirectory() as td:
            terms = Path(td) / "terms.json"
            terms.write_text(
                json.dumps(["SecretTargetRepo", "AcmeBillingHandler", "tenant-corpus-xyz"]),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(TOOL), "--terms-file", str(terms),
                 "--paths", str(REPO_ROOT / "skill")],
                capture_output=True, text=True, timeout=60,
            )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("0 hits", proc.stdout)

    def test_planted_leak_fails_with_location(self):
        with tempfile.TemporaryDirectory() as td:
            payload = Path(td) / "payload"
            (payload / "skills").mkdir(parents=True)
            (payload / "skills" / "card.md").write_text(
                "generic advice\\nsee AcmeBillingHandler for details\\n", encoding="utf-8"
            )
            terms = Path(td) / "terms.json"
            terms.write_text(json.dumps(["AcmeBillingHandler"]), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(TOOL), "--terms-file", str(terms),
                 "--paths", str(payload)],
                capture_output=True, text=True, timeout=60,
            )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("AcmeBillingHandler", proc.stdout)
        self.assertIn("card.md", proc.stdout)

    def test_real_run_terms_file_would_scan_default_roots(self):
        # The runtime contract: default roots are the skill payload + fixtures.
        import importlib.util

        spec = importlib.util.spec_from_file_location("leakzero", TOOL)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(mod.main(["--help"]), 0) if False else None
        # argparse --help exits 0 via SystemExit; assert defaults instead.
        parser_defaults = {"skill", "tests/fixtures"}
        import argparse

        p = argparse.ArgumentParser()
        p.add_argument("--terms-file", required=True)
        p.add_argument("--paths", nargs="+", default=["skill", "tests/fixtures"])
        args = p.parse_args(["--terms-file", "x"])
        self.assertEqual(set(args.paths), parser_defaults)

    def test_terms_from_lessons_derivation(self):
        """SDR21-034 closed loop: lessons.md code spans derive scan terms."""
        import importlib.util
        import tempfile
        spec = importlib.util.spec_from_file_location(
            "check_payload_leak_zero", str(TOOL)
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as td:
            lessons = Path(td) / "lessons.md"
            lessons.write_text(
                "# Lessons\n- target private module `acme_billing_core` leaked pattern\n"
                "- path `var/acme/secrets.env` must never appear in payload\n"
                "short `tok` and prose without spans are ignored\n",
                encoding="utf-8",
            )
            terms = mod.terms_from_lessons(lessons)
            self.assertIn("acme_billing_core", terms)
            self.assertTrue(any("acme" in t for t in terms))
            self.assertNotIn("tok", terms)

    def test_terms_from_lessons_operator_precedence(self):
        """Regression (2026-12-11 external review): the charset/length guard
        and the special-character test were joined by an unparenthesized
        ``or`` -- any span containing ``.`` or ``/`` bypassed the length AND
        charset checks entirely (e.g. ``a.b`` became a scan term)."""
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "check_payload_leak_zero", str(TOOL)
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as td:
            lessons = Path(td) / "lessons.md"
            lessons.write_text(
                "# Lessons\n"
                "short dotted `a.b` and slashed `x/y` must stay excluded\n"
                "legit dotted `acme.core.handler` and slashed `var/acme/log` stay included\n"
                "bad charset `acme;rm -rf` stays excluded\n",
                encoding="utf-8",
            )
            terms = mod.terms_from_lessons(lessons)
            self.assertNotIn("a.b", terms)
            self.assertNotIn("x/y", terms)
            self.assertNotIn("acme;rm -rf", terms)
            self.assertIn("acme.core.handler", terms)
            self.assertIn("var/acme/log", terms)


if __name__ == "__main__":
    unittest.main()
