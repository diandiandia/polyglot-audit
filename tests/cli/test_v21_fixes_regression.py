"""Regression tests for V2.1 runtime & auditability fixes.

Covers:
1. `CostTracker._six_ten_metrics` computing non-zero `invalid_task_ratio` from
   `quarantined_tasks` and `failed_tasks` in `loss_stats`.
2. `BudgetLedger.calibrate_backpressure` throttling and
   `BudgetLedger.refresh_backpressure` releasing `throttle_hunt` once the
   queued verify backlog drains.
3. `pause --reclaim` immediately expiring/releasing active `in_session` claims.
4. `finalize` producing schema-valid `v2.1` `F-UNVERIFIED-*` findings and
   publishing Layer A `candidates/chain-export.json` registered in `artifacts`.
5. `run(..., enable_s4=True)` skipping S4 execution when run transitions to `paused`.
6. Driver `heterogeneous` second-opinion prompts injecting reverse-challenge guidance.
7. `RunConfig.verify_max_files` wired from `config.json` to variant search
   (`schema_version == "2.1"`).
"""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = REPO_ROOT / "skill"
SKILL_SCRIPTS = SKILL_DIR / "scripts"
AUDIT_PY = SKILL_SCRIPTS / "audit.py"

if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

from auditkit.app.service import AuditAppService  # noqa: E402
from auditkit.contracts.schema_validator import load_schema, validate  # noqa: E402
from auditkit.ledger.budget import BudgetLedger  # noqa: E402
from auditkit.ledger.db import get_db_connection  # noqa: E402
from auditkit.ledger.locks import ControlInbox  # noqa: E402
from auditkit.ledger.task_queue import TaskQueue  # noqa: E402
from auditkit.reporting.cost import CostTracker  # noqa: E402


VULN_PY = """\
import pickle

def load_user_blob(raw_bytes):
    return pickle.loads(raw_bytes)
"""


def _make_config(
    target: Path,
    run_dir: Path,
    *,
    enable_s4: bool = False,
    verify_max_files: int | None = None,
    bucket_2_verify: int = 25,
) -> dict:
    cfg = {
        "schema_version": "2.1",
        "target": str(target),
        "run_dir": str(run_dir),
        "report_language": "en",
        "coverage_strategy": "exhaustive",
        "enable_s4": bool(enable_s4),
        "scope": {"include": ["*.py"], "exclude": []},
        "budgets": {
            "bucket_1_hunt": 25,
            "bucket_2_verify": bucket_2_verify,
            "bucket_3_escalate": 4,
        },
        "safety_acceptance": {
            "allow_unverified_execution": False,
            "allow_unverified_network": False,
            "allow_unverified_write": False,
            "user_approved": True,
        },
    }
    if verify_max_files is not None:
        cfg["verify_max_files"] = int(verify_max_files)
    return cfg


def _run_cli(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", str(AUDIT_PY)] + args,
        capture_output=True,
        text=True,
        timeout=120,
    )


class TestV21FixesRegression(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v21-fixes-"))
        self.app = AuditAppService(SKILL_DIR)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_cost_tracker_invalid_task_ratio_reflects_quarantined_and_failed(self):
        tracker = CostTracker()
        tracker.set_executed_tasks({"hunt": 4, "verify": 6})
        tracker.set_loss_stats(
            {"executed_tasks": 10, "quarantined_tasks": 1, "failed_tasks": 1, "retried_tasks": 0}
        )
        metrics = tracker.compute_metrics(100, 1)
        six_ten = metrics["six_ten_metrics"]
        self.assertEqual(six_ten["invalid_task_ratio"]["status"], "computed")
        self.assertAlmostEqual(six_ten["invalid_task_ratio"]["value"], 0.2, places=6)

    def test_budget_backpressure_calibrate_and_refresh_release(self):
        target = self.tmp / "src_bp"
        run_dir = self.tmp / "run_bp"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(
            str(target), str(run_dir), _make_config(target, run_dir, bucket_2_verify=4)
        )
        run_id = prep["run_id"]

        with get_db_connection(run_dir / "events.db") as conn:
            budget = BudgetLedger(conn)
            # Trigger throttle with high candidate rate and pending verify > bucket_2_verify remaining (4).
            res = budget.calibrate_backpressure(
                run_id,
                completed_hunt_units=2,
                candidates_produced=4,
                pending_hunt_units=4,
                pending_verify_tasks=5,
            )
            self.assertTrue(res["throttle_hunt"])
            self.assertTrue(budget.is_hunt_throttled(run_id))

            # Clear verify backlog (pending_verify_tasks == 0 in DB) and release backpressure.
            conn.execute(
                "UPDATE tasks SET state = 'done' WHERE run_id = ? AND kind IN ('verify', 'connect')",
                (run_id,),
            )
            conn.commit()
            still_throttled = budget.refresh_backpressure(run_id)
            self.assertFalse(still_throttled)
            self.assertFalse(budget.is_hunt_throttled(run_id))

    def test_pause_reclaim_releases_active_in_session_lease(self):
        target = self.tmp / "src_reclaim"
        run_dir = self.tmp / "run_reclaim"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(str(target), str(run_dir), _make_config(target, run_dir))
        run_id = prep["run_id"]

        self.app.run(run_dir, run_id=run_id, host="session")
        offers = self.app.next(run_id, run_dir, batch_size=2)
        self.assertGreaterEqual(len(offers), 1)
        claimed_ids = [o["task_id"] for o in offers]

        # CLI pause --reclaim expires active claims and returns tasks to pending.
        proc = _run_cli(
            ["pause", "--format", "json", "--run-dir", str(run_dir), "--reclaim"]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        envelope = json.loads(proc.stdout)
        payload = envelope.get("value", envelope)
        self.assertEqual(payload["state"], "paused")
        self.assertGreaterEqual(len(payload.get("reclaimed_attempt_ids") or []), len(claimed_ids))

        with get_db_connection(run_dir / "events.db") as conn:
            states = {
                r["task_id"]: r["state"]
                for r in conn.execute("SELECT task_id, state FROM tasks WHERE run_id = ?", (run_id,)).fetchall()
            }
            for tid in claimed_ids:
                self.assertEqual(states[tid], "pending")

    def test_unverified_finding_schema_v21_and_chain_export_published(self):
        target = self.tmp / "src_unverified"
        run_dir = self.tmp / "run_unverified"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(str(target), str(run_dir), _make_config(target, run_dir))
        run_id = prep["run_id"]

        with get_db_connection(run_dir / "events.db") as conn:
            queue = TaskQueue(conn)
            queue.enqueue(
                run_id,
                "verify:unverified_check",
                "verify",
                {
                    "schema_version": "2.1",
                    "task_id": "verify:unverified_check",
                    "task_kind": "verify",
                    "verify_task_id": "verify:unverified_check",
                    "input": {
                        "candidate": {
                            "candidate_id": "C-UNV-1",
                            "unit_id": "U-1",
                            "issue_id": "CWE-502",
                            "source_kind": "http_param",
                            "source": {"path": "app.py", "line": 3, "symbol": "raw_bytes"},
                            "sink": {"path": "app.py", "line": 4, "symbol": "pickle.loads"},
                        },
                    },
                },
                priority=90.0,
                validate_spec=False,
            )

        fin = self.app.finalize(run_id, run_dir)
        self.assertEqual(fin.get("final_state") or fin.get("state"), "incomplete")

        finding_schema = load_schema("finding")
        findings_files = list((run_dir / "findings").glob("F-UNVERIFIED-*.json")) + list(
            (run_dir / "findings").glob("F-UNVERIFIED-*/record.json")
        )
        self.assertGreaterEqual(len(findings_files), 1)
        for fp in findings_files:
            obj = json.loads(fp.read_text(encoding="utf-8"))
            self.assertEqual(obj.get("schema_version"), "2.1")
            errs = validate(obj, finding_schema)
            self.assertEqual(errs, [], f"F-UNVERIFIED schema errors: {errs}")

        chain_export = run_dir / "candidates" / "chain-export.json"
        self.assertTrue(chain_export.is_file(), "candidates/chain-export.json must be published")
        with get_db_connection(run_dir / "events.db") as conn:
            art = conn.execute(
                "SELECT relative_path, layer FROM artifacts WHERE run_id = ? AND relative_path = ?",
                (run_id, "candidates/chain-export.json"),
            ).fetchone()
            self.assertIsNotNone(art)
            self.assertEqual(art["layer"], "A")

    def test_run_enable_s4_skips_when_paused(self):
        target = self.tmp / "src_s4_paused"
        run_dir = self.tmp / "run_s4_paused"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(
            str(target), str(run_dir), _make_config(target, run_dir, enable_s4=True)
        )
        run_id = prep["run_id"]

        def _pause_mid_loop(claim):
            ControlInbox(run_dir).deposit("pause", {"run_id": run_id, "reason": "mid_loop_pause"})
            kind = (claim.get("spec") or {}).get("task_kind") or claim.get("kind") or "recon"
            return {
                "schema_version": "2.1",
                "task_id": claim["task_id"],
                "attempt_id": claim["attempt_id"],
                "snapshot_id": prep["snapshot_id"],
                "unit_id": claim.get("spec", {}).get("unit_id", "U-0"),
                "kind": kind,
                "coverage": {"supplied_ranges": []},
                "records": [],
                "overflow": [],
            }

        called = []
        with mock.patch.object(
            self.app,
            "_execute_s4_prove_if_enabled",
            side_effect=lambda *a, **kw: called.append(True),
        ):
            res = self.app.run(
                run_dir,
                run_id=run_id,
                host="driver",
                enable_s4=True,
                execute_fn=_pause_mid_loop,
            )
        self.assertEqual(res["state"], "paused")
        self.assertEqual(called, [], "S4 must not execute when run state is paused")

    def test_driver_heterogeneous_second_opinion_injects_reverse_challenge(self):
        target = self.tmp / "src_so_prompt"
        run_dir = self.tmp / "run_so_prompt"
        target.mkdir()
        (target / "app.py").write_text(VULN_PY, encoding="utf-8")
        prep = self.app.prepare(str(target), str(run_dir), _make_config(target, run_dir))
        run_id = prep["run_id"]

        self.app.run(run_dir, run_id=run_id, host="session")
        offers = self.app.next(run_id, run_dir, batch_size=1)
        self.assertGreaterEqual(len(offers), 1)
        rel_pkt = offers[0].get("packet_ref") or f"tasks/{offers[0]['task_id']}/packet.json"
        claim = {
            "task_id": offers[0]["task_id"],
            "attempt_id": offers[0]["attempt_id"],
            "packet_ref": rel_pkt,
            "spec": {"second_opinion": True, "second_opinion_strategy": "heterogeneous"},
        }
        driver_prompt = self.app._build_worker_prompt(claim, run_dir, driver_mode=True)
        session_prompt = self.app._build_worker_prompt(claim, run_dir, driver_mode=False)
        self.assertIn("Driver Single-Model Adversarial Second Opinion", driver_prompt)
        self.assertIn("reverse-challenge", driver_prompt)
        self.assertNotIn("Driver Single-Model Adversarial Second Opinion", session_prompt)

    def test_verify_max_files_wired_and_variant_search_v21(self):
        target = self.tmp / "src_vmax"
        run_dir = self.tmp / "run_vmax"
        target.mkdir()
        for idx in range(5):
            (target / f"m{idx}.py").write_text(VULN_PY, encoding="utf-8")
        self.app.prepare(
            str(target), str(run_dir), _make_config(target, run_dir, verify_max_files=2)
        )

        snapshot_data = self.app._load_snapshot_files(run_dir, max_files=2)
        finding = {
            "schema_version": "2.1",
            "finding_id": "F-VMAX-1",
            "title": "Unsafe pickle.loads",
            "issue_id": "CWE-502",
            "sink": {"path": "m0.py", "line": 4, "symbol": "pickle.loads"},
            "source": {"path": "m0.py", "line": 3, "symbol": "raw_bytes"},
        }
        cfg = json.loads((run_dir / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg.get("verify_max_files"), 2)
        self.app._attach_variant_search(finding, snapshot_data, max_files=cfg["verify_max_files"])
        vs = finding.get("variant_search") or {}
        self.assertEqual(vs.get("schema_version"), "2.1")
        self.assertTrue(vs.get("truncated"))


if __name__ == "__main__":
    unittest.main()
