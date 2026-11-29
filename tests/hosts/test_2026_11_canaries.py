"""STR21-024 / SDR21-009: 2026-11 counterexample probes -- simulated regression.

The two historical real-host failures must be DETECTED by real probes, never
asserted:

1. Omitting the user-settings flag drops host authentication
   (``--setting-sources user`` dependency) -> probe returns MITIGATED with an
   auth signature, never ENFORCED.
2. Default permission mode refuses/stalls headless -> probe returns MITIGATED
   (refusal signature or stall), never ENFORCED.

A well-behaved host that answers bare headless calls is honestly ENFORCED on
both dimensions. Inconclusive failures stay UNKNOWN. Run from tests/hosts/
(same layout as the other fake-host suites).
"""

import os
import stat
import unittest
from pathlib import Path

from auditkit.hosts.capabilities import FeatureState
from auditkit.hosts.doctor import Doctor
from auditkit.hosts.probes import (
    probe_headless_default_permission,
    probe_user_settings_auth_dependency,
)


def _write_exec(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


CLAUDE_OK = "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do case \"$1\" in --print) shift; echo '{\"ok\": true}'; exit 0;; esac; shift; done\necho 'usage' >&2\nexit 2\n"

CLAUDE_AUTH_DEPENDENT = (
    "#!/bin/sh\n"
    "while [ \"$#\" -gt 0 ]; do case \"$1\" in --print) shift; echo 'Error: Not logged in. Please run claude login.' >&2; exit 1;; esac; shift; done\n"
    "exit 1\n"
)

CLAUDE_PERMISSION_REFUSING = (
    "#!/bin/sh\n"
    "while [ \"$#\" -gt 0 ]; do case \"$1\" in --print) shift; echo 'Error: file access requires permission approval' >&2; exit 1;; esac; shift; done\n"
    "exit 1\n"
)


class Test2026_11CanaryProbes(unittest.TestCase):

    def setUp(self):
        import tempfile

        self.tmp = Path(tempfile.mkdtemp(prefix="canary-2026-11-"))

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_auth_dependency_detected_and_not_mislabeled_enforced(self):
        binary = _write_exec(self.tmp, "claude", CLAUDE_AUTH_DEPENDENT)
        feat = probe_user_settings_auth_dependency(str(binary), "claude", timeout=10)
        self.assertEqual(feat["state"], FeatureState.MITIGATED)
        self.assertIn("auth", feat["reason"].lower())

    def test_clean_host_reports_enforced_auth_dimension(self):
        binary = _write_exec(self.tmp, "claude", CLAUDE_OK)
        feat = probe_user_settings_auth_dependency(str(binary), "claude", timeout=10)
        self.assertEqual(feat["state"], FeatureState.ENFORCED)

    def test_permission_refusal_detected_and_not_mislabeled_enforced(self):
        binary = _write_exec(self.tmp, "claude", CLAUDE_PERMISSION_REFUSING)
        feat = probe_headless_default_permission(str(binary), "claude", timeout=10)
        self.assertEqual(feat["state"], FeatureState.MITIGATED)
        self.assertIn("permission", feat["reason"].lower())

    def test_clean_host_reports_enforced_permission_dimension(self):
        binary = _write_exec(self.tmp, "claude", CLAUDE_OK)
        feat = probe_headless_default_permission(str(binary), "claude", timeout=10)
        self.assertEqual(feat["state"], FeatureState.ENFORCED)

    def test_inconclusive_failure_stays_unknown(self):
        body = "#!/bin/sh\necho 'segfault core dumped' >&2\nexit 139\n"
        binary = _write_exec(self.tmp, "claude", body)
        for probe in (probe_user_settings_auth_dependency, probe_headless_default_permission):
            feat = probe(str(binary), "claude", timeout=10)
            self.assertEqual(feat["state"], FeatureState.UNKNOWN, probe.__name__)

    def test_doctor_integrates_real_probe_results(self):
        _write_exec(self.tmp, "claude", CLAUDE_AUTH_DEPENDENT)
        _write_exec(self.tmp, "codex", CLAUDE_OK)
        with unittest.mock.patch.dict(os.environ, {"PATH": str(self.tmp)}):
            caps = Doctor().probe(probe_cli=True, probe_level="headless")
        claude = next(c for c in caps if c["adapter"] == "claude_cli")
        auth = claude["features"]["user_settings_auth_dependency"]
        perm = claude["features"]["headless_default_permission_mode"]
        # Counterexample #1 measured, never asserted: the auth signature was
        # detected and the dimension is NOT enforced.
        self.assertEqual(auth["state"], FeatureState.MITIGATED)
        self.assertIn("2026-11 regression probe", auth["method"])
        # The permission probe ran too (bare call fails on auth before any
        # permission dialog, so its signature here is the auth text -> the
        # honest outcome is UNKNOWN or MITIGATED, never ENFORCED).
        self.assertIn(perm["state"], (FeatureState.MITIGATED, FeatureState.UNKNOWN))

    def test_doctor_without_binary_keeps_unknown_not_mitigated(self):
        empty_dir = self.tmp / "empty"
        empty_dir.mkdir()
        with unittest.mock.patch.dict(os.environ, {"PATH": str(empty_dir)}):
            caps = Doctor().probe(probe_cli=False, probe_level="headless")
        claude = next(c for c in caps if c["adapter"] == "claude_cli")
        auth = claude["features"]["user_settings_auth_dependency"]
        perm = claude["features"]["headless_default_permission_mode"]
        self.assertEqual(auth["state"], FeatureState.UNKNOWN)
        self.assertEqual(perm["state"], FeatureState.UNKNOWN)


import unittest.mock  # noqa: E402  (used above in test methods)

if __name__ == "__main__":
    unittest.main()
