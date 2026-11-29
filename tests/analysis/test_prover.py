"""Tests for optional OS-sandboxed S4 `ProveRunner` (`SWR21-021`, `SD §4.7`)."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from auditkit.analysis.prover import ProveRunner
from auditkit.analysis.verifier import Verifier
from auditkit.contracts.errors import InvalidInputError, SandboxUnavailableError
from auditkit.contracts.semantic_validator import SemanticValidator


def _sample_e2_finding() -> dict:
    verifier = Verifier(enforce_attempt_gate=True)
    return verifier.create_finding_from_candidate(
        {
            "candidate_id": "cand-s4-1",
            "issue": "py_cmdi",
            "source": {"path": "app.py", "line": 10, "symbol": "req_cmd", "kind": "http"},
            "sink": {"path": "runner.py", "line": 22, "symbol": "system", "kind": "cmd_exec"},
            "steps": [
                {"path": "app.py", "line": 10, "role": "source", "note": "user cmd"},
                {"path": "runner.py", "line": 22, "role": "sink", "note": "os.system"},
            ],
            "provenance": {"hunt_tasks": ["t-h1"], "hunt_attempt_id": "att-hunt-1"},
        },
        "confirmed",
        "t-v1",
        impact=4,
        exploitability=4,
        impact_why="Arbitrary OS command execution",
        exploitability_why="HTTP input flows unvalidated into shell sink",
        verify_attempt_id="att-verify-1",
    )


class TestProveRunnerS4(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="prover-s4-"))
        self.run_dir = self.tmp / "run"
        self.run_dir.mkdir(parents=True)
        self.target_dir = self.tmp / "target"
        self.target_dir.mkdir(parents=True)
        self.sandbox_tmp = self.tmp / "sandbox_tmp"
        self.sandbox_tmp.mkdir(parents=True)
        self.valid_cfg = {
            "no_network": True,
            "readonly_target": True,
            "tmpdir": str(self.sandbox_tmp),
            "timeout_seconds": 10,
            "max_memory_mb": 128,
        }

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_missing_any_sandbox_condition_raises_and_keeps_e2_intact(self):
        finding = _sample_e2_finding()
        invoked = {"called": False}

        def _never_run(_f, _cfg):
            invoked["called"] = True
            return {"exit_code": 0, "reproduced": True}

        bad_variants = [
            {**self.valid_cfg, "no_network": False},
            {**self.valid_cfg, "readonly_target": False},
            {**self.valid_cfg, "tmpdir": ""},
            {**self.valid_cfg, "tmpdir": str(self.target_dir / "nested")},  # inside target!
            {**self.valid_cfg, "timeout_seconds": 0},
            {**self.valid_cfg, "max_memory_mb": 4},
            {**self.valid_cfg, "os_sandbox_available": False},
        ]
        for bad_cfg in bad_variants:
            with self.assertRaises(SandboxUnavailableError):
                ProveRunner().execute(
                    finding,
                    bad_cfg,
                    run_dir=self.run_dir,
                    target_dir=self.target_dir,
                    executor=_never_run,
                )
        self.assertFalse(invoked["called"], "Target code must NEVER run if sandbox check fails")
        self.assertEqual(finding["evidence_level"], "E2")
        self.assertEqual(list((self.run_dir / "prove").glob("*.json")) if (self.run_dir / "prove").exists() else [], [])

    def test_valid_sandbox_writes_prove_artifact_and_upgrades_e2_to_e3(self):
        finding = _sample_e2_finding()
        runner = ProveRunner()
        res = runner.execute(
            finding,
            self.valid_cfg,
            run_dir=self.run_dir,
            target_dir=self.target_dir,
            attempt_id="att-prove-1",
            prove_task_id="pt-001",
            command=["/bin/true"],
        )
        self.assertTrue(res["reproduced"])
        rec = res["prove_record"]
        self.assertTrue(rec["sandbox_verified"])
        self.assertEqual(
            rec["sandbox_checks"],
            {"no_network": True, "readonly_target": True, "tmpdir_only": True, "resource_caps": True},
        )
        art_file = self.run_dir / rec["artifact_path"]
        self.assertTrue(art_file.is_file())
        saved = json.loads(art_file.read_text(encoding="utf-8"))
        self.assertEqual(saved["finding_id"], finding["finding_id"])

        upgraded = res["finding"]
        self.assertEqual(upgraded["evidence_level"], "E3")
        self.assertIn("pt-001", upgraded["provenance"]["prove_tasks"])
        self.assertEqual(upgraded["provenance"]["prove_record_ref"], rec["artifact_path"])
        SemanticValidator().validate_finding(upgraded, {"run_dir": self.run_dir})

    def test_unreproduced_probe_preserves_e2(self):
        finding = _sample_e2_finding()
        res = ProveRunner().execute(
            finding,
            self.valid_cfg,
            run_dir=self.run_dir,
            target_dir=self.target_dir,
            executor=lambda _f, _c: {"exit_code": 1, "reproduced": False},
        )
        self.assertFalse(res["reproduced"])
        self.assertEqual(res["finding"]["evidence_level"], "E2")

    def test_unconfirmed_finding_refused(self):
        f = _sample_e2_finding()
        f["evidence_level"] = "E1"
        f["verdict"] = "needs_validation"
        with self.assertRaises(InvalidInputError):
            ProveRunner().execute(f, self.valid_cfg, run_dir=self.run_dir)


if __name__ == "__main__":
    unittest.main()
