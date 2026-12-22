"""Prepare atomicity: an interrupted prepare must not poison retries (RUN-LESSONS 4run L6).

A real campaign prepare died silently mid-flight and left a half-dossier
(snapshot + ledger + run.json, no tasks). Every retry was refused behind the
opaque "Run directory already exists and is non-empty" gate until the
operator hand-deleted the directory. The fix writes a ``.prepare_in_progress``
marker before any heavy work and removes it only after run.json reaches
``ready``:

- marker present (and run.json absent / unparseable / not ``ready``):
  the directory is provably an unpublished corpse -> discarded, retry
  proceeds fresh;
- marker present but run.json already ``ready``: death inside the
  publish->marker-delete window may hold a usable run -> refuse with an
  actionable message, the operator decides;
- marker absent and directory non-empty: a completed run -> the original
  refusal stands.
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_SKILL_SCRIPTS = Path(__file__).resolve().parents[2] / "skill" / "scripts"
if str(_SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SKILL_SCRIPTS))

from auditkit.app.service import PREPARE_IN_PROGRESS_MARKER, AuditAppService  # noqa: E402
from auditkit.contracts.errors import LedgerCorruptError  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = REPO_ROOT / "skill"


class TestPrepareAtomicity(unittest.TestCase):
    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="prepare-atomicity-"))
        self.app = AuditAppService(SKILL_DIR)
        self.target = self.temp_dir / "target"
        (self.target / "src").mkdir(parents=True)
        (self.target / "src" / "mod.py").write_text(
            "import pickle\n\n\ndef handle(p):\n    return pickle.loads(p)\n",
            encoding="utf-8",
        )
        self.run_dir = self.temp_dir / "run"
        self.config = {
            "schema_version": "2.1",
            "target": str(self.target),
            "run_dir": str(self.run_dir),
            "report_language": "en",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {"bucket_1_hunt": 4, "bucket_2_verify": 4, "bucket_3_escalate": 0},
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        }

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _write_corpse(self, run_json_content=None):
        """Simulate a prepare death: in-progress marker plus arbitrary debris."""
        self.run_dir.mkdir(parents=True)
        (self.run_dir / PREPARE_IN_PROGRESS_MARKER).write_text(
            json.dumps({"pid": 12345, "started_at": "2026-12-22T00:00:00Z"}), encoding="utf-8"
        )
        (self.run_dir / "events.db").write_bytes(b"debris")
        if run_json_content is not None:
            (self.run_dir / "run.json").write_text(run_json_content, encoding="utf-8")

    # ------------------------------------------------- auto-recovery path
    def test_corpse_without_run_json_is_discarded_and_retry_succeeds(self):
        self._write_corpse()
        envelope = self.app.prepare(self.target, self.run_dir, self.config)
        self.assertTrue(envelope["run_id"].startswith("run-"))
        self.assertFalse(
            (self.run_dir / PREPARE_IN_PROGRESS_MARKER).exists(),
            "successful prepare must consume the marker",
        )

    def test_corpse_with_unparseable_run_json_is_discarded(self):
        self._write_corpse(run_json_content="not-json{{{")
        envelope = self.app.prepare(self.target, self.run_dir, self.config)
        self.assertTrue(envelope["run_id"].startswith("run-"))

    def test_failed_prepare_leaves_tombstone_then_recovers(self):
        """The true L6 scenario: prepare crashes mid-flight -> marker tombstone
        stays -> the very next prepare auto-recovers instead of refusing."""
        import auditkit.ledger.artifacts as artifacts_module

        calls = {"n": 0}

        def exploding_publish(*args, **kwargs):
            calls["n"] += 1
            raise RuntimeError("simulated mid-prepare death")

        with mock.patch.object(
            artifacts_module.ArtifactManager, "publish_artifact", side_effect=exploding_publish
        ):
            with self.assertRaises(RuntimeError):
                self.app.prepare(self.target, self.run_dir, self.config)
        self.assertTrue(
            (self.run_dir / PREPARE_IN_PROGRESS_MARKER).exists(),
            "a failed prepare keeps its marker tombstone",
        )
        self.assertEqual(calls["n"], 1)

        envelope = self.app.prepare(self.target, self.run_dir, self.config)
        self.assertTrue(envelope["run_id"].startswith("run-"))
        self.assertFalse((self.run_dir / PREPARE_IN_PROGRESS_MARKER).exists())

    # -------------------------------------------------- conservative paths
    def test_ready_corpse_is_refused_with_actionable_error(self):
        """Death inside the publish->marker-delete window: run.json says ready,
        so the tool must not destroy a possibly usable run."""
        self._write_corpse(run_json_content=json.dumps({"state": "ready"}))
        with self.assertRaises(LedgerCorruptError) as ctx:
            self.app.prepare(self.target, self.run_dir, self.config)
        self.assertIn("ready", str(ctx.exception))
        self.assertIn("manually", str(ctx.exception))

    def test_completed_prepare_directory_still_refused(self):
        """No marker + non-empty directory = a completed run: original refusal."""
        self.app.prepare(self.target, self.run_dir, self.config)
        with self.assertRaises(LedgerCorruptError) as ctx:
            self.app.prepare(self.target, self.run_dir, self.config)
        self.assertIn("non-empty", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
