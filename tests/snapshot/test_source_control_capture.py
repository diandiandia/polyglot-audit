"""`source_control` read-only capture (STR21-112 / SDR21-021 flow-down).

Snapshot collection must read Git repository metadata read-only (head, dirty
status) into `run.json`-adjacent manifest metadata, and a non-Git directory is
honestly recorded as `non_git` without blocking `prepare`.
"""

import subprocess
import tempfile
import shutil
import unittest
from pathlib import Path

from auditkit.snapshot.collector import check_git_status
from auditkit.snapshot.manifest import SnapshotManifest


class TestSourceControlCapture(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v21-srcctl-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _git(self, *args: str) -> None:
        subprocess.run(["git", *args], cwd=self.tmp, check=True, capture_output=True)

    def test_git_repo_reports_head_and_status(self):
        self._git("init", "-q", "repo")
        (self.tmp / "repo" / "a.py").write_text("x = 1\n", encoding="utf-8")
        self._git("-C", "repo", "add", "a.py")
        self._git("-C", "repo", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "init")
        meta = check_git_status(self.tmp / "repo")
        self.assertEqual(meta.get("status"), "clean")
        self.assertTrue(meta.get("head"))
        self.assertEqual(meta.get("vcs"), "git")

    def test_dirty_repo_reports_dirty(self):
        self._git("init", "-q", "repo")
        (self.tmp / "repo" / "b.py").write_text("y = 2\n", encoding="utf-8")
        meta = check_git_status(self.tmp / "repo")
        self.assertEqual(meta.get("status"), "dirty")

    def test_non_git_recorded_without_raising(self):
        (self.tmp / "plain" / "src").mkdir(parents=True)
        meta = check_git_status(self.tmp / "plain")
        self.assertEqual(meta.get("status"), "non_git")

    def test_manifest_carries_source_control_and_serializes(self):
        m = SnapshotManifest(
            snapshot_id="snp-src",
            root_hash="ab" * 32,
            files=[],
            excluded=[],
            denominators={"snapshot_total": 0, "plan_scoped_total": 0},
            source_control={"vcs": "git", "head": "cafe" * 10, "status": "clean"},
        )
        data = m.to_dict()
        self.assertEqual(data["source_control"]["status"], "clean")
        self.assertEqual(data["source_control"]["head"], "cafe" * 10)
        # to_dict -> save_json -> load_json round trip via tmp file
        p = self.tmp / "manifest.json"
        m.save_json(str(p))
        loaded = SnapshotManifest.load_json(str(p))
        self.assertEqual(loaded.source_control.get("status"), "clean")

    def test_manifest_defaults_to_unknown_source_control(self):
        m = SnapshotManifest(
            snapshot_id="snp-src2",
            root_hash="cd" * 32,
            files=[],
            excluded=[],
            denominators={"snapshot_total": 0, "plan_scoped_total": 0},
        )
        self.assertEqual(m.source_control.get("status"), "unknown")


if __name__ == "__main__":
    unittest.main()
