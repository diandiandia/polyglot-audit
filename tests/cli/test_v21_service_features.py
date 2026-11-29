"""Integration tests for V2.1 AuditAppService & CLI feature wiring (`SWR21-018`..`SWR21-021`).

Covers end-to-end orchestration beyond unit helpers:
1. `enable_s4`: `AuditAppService.run(..., enable_s4=True)` handling `SandboxUnavailableError`
   honestly (`s4_sandbox_unavailable` gap, keeping finding at `E2`) and upgrading a
   High/Critical confirmed `E2` finding to `E3` (`prove/<id>.json` + `adjudicated-s4-<fid>.json`)
   when bounded OS sandbox preconditions are satisfied.
2. `sample_falsify`: `_on_recon_result` auto-enqueuing `falsify:<guard_id>` tasks when recon
   reports an `observed` global guard claim (`applicability: "*"`).
3. `skipped_ranges` & `unexamined_categories`: `AuditAppService` recording `unexamined_categories`
   immediately without auto-retry and capping `skipped_ranges` to at most 1 `cont:skip:` retry
   before recording a residual `skipped_ranges` blocking gap.
4. `--link-prior-run`: `AuditAppService.prepare` + CLI `prepare` rejecting mismatched
   snapshots (`SNAPSHOT_DRIFT`) and preserving prior run provenance on matching `snapshot_id`.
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

from auditkit.analysis.hunter import HuntResultParser  # noqa: E402
from auditkit.analysis.rating import RatingEngine  # noqa: E402
from auditkit.analysis.verifier import Verifier  # noqa: E402
from auditkit.app.service import AuditAppService  # noqa: E402
from auditkit.contracts.errors import CorruptRunError, SnapshotDriftError  # noqa: E402
from auditkit.contracts.schema_validator import SchemaValidator, load_schema  # noqa: E402
from auditkit.ledger.artifacts import ArtifactManager  # noqa: E402
from auditkit.ledger.db import get_db_connection  # noqa: E402
from auditkit.ledger.task_queue import TaskQueue  # noqa: E402
from auditkit.reporting.generator import ReportGenerator  # noqa: E402


VULN_PY = """\
import pickle

def load_user_blob(raw_bytes):
    return pickle.loads(raw_bytes)
"""


def _make_config(target: Path, run_dir: Path, *, enable_s4: bool = False) -> dict:
    return {
        "schema_version": "2.1",
        "target": str(target),
        "run_dir": str(run_dir),
        "report_language": "en",
        "coverage_strategy": "exhaustive",
        "enable_s4": bool(enable_s4),
        "scope": {"include": ["*.py"], "exclude": []},
        "budgets": {
            "bucket_1_hunt": 25,
            "bucket_2_verify": 25,
            "bucket_3_escalate": 6 if enable_s4 else 2,
        },
        "safety_acceptance": {
            "allow_unverified_execution": False,
            "allow_unverified_network": False,
            "allow_unverified_write": False,
            "user_approved": True,
        },
    }


def _file_sha(snapshot_root: Path, rel_path: str) -> str:
    manifest = json.loads((snapshot_root / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest.get("files") or []:
        if entry.get("path") == rel_path:
            return entry["sha256"]
    raise KeyError(f"missing {rel_path} in manifest")


class _StubAdapter:
    host = "claude"
    max_retries = 0
    backoff_base = 0.0
    backoff_max = 0.0


def prep1_proc_stdout(proc):
    return proc.stdout


def _run_cli(args):
    return subprocess.run(
        [sys.executable, "-I", str(AUDIT_PY)] + args,
        capture_output=True,
        text=True,
        timeout=120,
    )


class TestV21ServiceFeatures(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v21-features-"))
        self.app = AuditAppService(SKILL_DIR)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _gap_kinds(self, run_dir: Path, run_id: str) -> list[str]:
        with get_db_connection(run_dir / "events.db") as conn:
            rows = conn.execute(
                "SELECT payload_json FROM events WHERE run_id = ? AND event_type = 'analysis_gap_recorded'",
                (run_id,),
            ).fetchall()
        return [json.loads(r["payload_json"]).get("gap_kind", "") for r in rows]

    @staticmethod
    def _task_info(run_dir: Path, task_id: str) -> tuple[str, dict]:
        with get_db_connection(run_dir / "events.db") as conn:
            row = conn.execute("SELECT task_key, spec_json FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        return str(row["task_key"] or ""), json.loads(row["spec_json"] or "{}")

    def _init_target(self, name: str = "app") -> Path:
        target = self.tmp / f"target-{name}"
        (target / "src").mkdir(parents=True, exist_ok=True)
        (target / "src" / "loader.py").write_text(VULN_PY, encoding="utf-8")
        return target

    # ------------------------------------------------- sample_falsify in _on_recon_result
    def test_sample_falsify_auto_enqueued_on_observed_global_guard(self):
        target = self._init_target("falsify")
        run_dir = self.tmp / "run-falsify"
        with mock.patch("auditkit.inventory.slicer.MIN_BATCH_TOKENS", 1):
            prep = self.app.prepare(target, run_dir, _make_config(target, run_dir))
        run_id = prep["run_id"]
        self.app.activate(run_id, run_dir)

        with get_db_connection(run_dir / "events.db") as conn:
            claims = TaskQueue(conn).next_batch(run_id, limit=5, mode="in_session", run_dir=run_dir)
            recon_claim = next(c for c in claims if c["kind"] == "recon")

        claim_file = run_dir / "tasks" / recon_claim["task_id"] / "attempts" / recon_claim["attempt_id"] / "claim.json"
        token = json.loads(claim_file.read_text(encoding="utf-8"))["claim_token"]
        recon_res = {
            "schema_version": "2.1",
            "task_id": recon_claim["task_id"],
            "attempt_id": recon_claim["attempt_id"],
            "kind": "recon",
            "coverage": [],
            "records": [{
                "schema_version": "2.1",
                "guard_id": "global-auth-mw",
                "status": "observed",
                "mechanism": "global auth decorator",
                "applicability": "*",
                "anchors": [],
                "exceptions": [],
            }],
            "overflow": [],
        }
        self.app.submit(run_id, recon_claim["attempt_id"], recon_res, run_dir=run_dir, claim_token=token)

        with get_db_connection(run_dir / "events.db") as conn:
            falsify_rows = conn.execute(
                "SELECT task_id, task_key, kind, spec_json FROM tasks WHERE run_id = ? AND task_key LIKE 'falsify:%'",
                (run_id,),
            ).fetchall()
        self.assertEqual(len(falsify_rows), 1)
        row = falsify_rows[0]
        self.assertEqual(row["task_key"], "falsify:global-auth-mw")
        self.assertEqual(row["kind"], "hunt")
        spec = json.loads(row["spec_json"])
        self.assertEqual(spec.get("hunt_mode"), "continuation")
        self.assertEqual((spec.get("unit") or {}).get("unit_id"), "cont:falsify:global-auth-mw")
        # SWR21-018: the falsification directive MUST travel inside the spec
        fals = spec.get("falsification")
        self.assertIsInstance(fals, dict)
        self.assertEqual(fals.get("guard_id"), "global-auth-mw")
        self.assertIn("falsified", fals.get("hypothesis", ""))

        # The published packet carries the directive inside <untrusted_derived>
        # and the explicit falsified-record reporting contract.
        claim2 = self.app.next_batch(run_id, 10, run_dir=run_dir)
        falsify_offer = next(c for c in claim2 if c["task_id"] == row["task_id"])
        packet_path = run_dir / "tasks" / falsify_offer["task_id"] / "packet.json"
        packet = json.loads(packet_path.read_text(encoding="utf-8"))
        self.assertIn("untrusted_derived", packet.get("prompt_text", ""))
        self.assertIn("global-auth-mw", packet.get("prompt_text", ""))
        self.assertIn('"falsified"', packet.get("prompt_text", ""))

        # Falsify-result writeback: a {guard_id, falsified} record updates the
        # guard baseline via recon_guard_recorded with falsified_verified.
        claim_file2 = (
            run_dir / "tasks" / falsify_offer["task_id"] / "attempts" / falsify_offer["attempt_id"] / "claim.json"
        )
        token2 = json.loads(claim_file2.read_text(encoding="utf-8"))["claim_token"]
        falsify_spec = json.loads(
            get_db_connection(run_dir / "events.db")
            .execute(
                "SELECT spec_json FROM tasks WHERE task_id = ?", (falsify_offer["task_id"],)
            )
            .fetchone()["spec_json"]
        )
        falsify_ranges = list((falsify_spec.get("unit") or {}).get("ranges") or [])
        falsify_res = {
            "schema_version": "2.1",
            "task_id": falsify_offer["task_id"],
            "attempt_id": falsify_offer["attempt_id"],
            "kind": "hunt",
            "coverage": [{
                "schema_version": "2.1",
                "snapshot_id": json.loads((run_dir / "run.json").read_text(encoding="utf-8"))["snapshot_id"],
                "unit_id": "cont:falsify:global-auth-mw",
                "dimension": "context_supplied",
                "ranges": falsify_ranges,
            }],
            "records": [{
                "schema_version": "2.1",
                "guard_id": "global-auth-mw",
                "status": "unknown",
                "mechanism": "falsification probe: edge route skipped decorator",
                "anchors": [],
                "applicability": "*",
                "exceptions": [],
                "falsified": True,
            }],
            "overflow": [],
        }
        self.app.submit(
            run_id, falsify_offer["attempt_id"], falsify_res, run_dir=run_dir, claim_token=token2
        )
        conn3 = get_db_connection(run_dir / "events.db")
        try:
            events = [
                json.loads(r["payload_json"])
                for r in conn3.execute(
                    "SELECT payload_json FROM events WHERE run_id = ? AND event_type = 'recon_guard_recorded'",
                    (run_id,),
                ).fetchall()
            ]
        finally:
            conn3.close()
        falsified = [e for e in events if e.get("falsified_verified") is True]
        self.assertEqual(len(falsified), 1)
        self.assertEqual(falsified[0]["guard_id"], "global-auth-mw")

    # -------------------------------- skipped_ranges max 1 cont:skip: retry & unexamined_categories
    def test_skipped_ranges_max_one_retry_and_unexamined_categories(self):
        target = self._init_target("skip")
        run_dir = self.tmp / "run-skip"
        with mock.patch("auditkit.inventory.slicer.MIN_BATCH_TOKENS", 1):
            prep = self.app.prepare(target, run_dir, _make_config(target, run_dir))
        run_id = prep["run_id"]

        seen_cont_tasks = []

        def execute_fn(claim):
            kind = claim["kind"]
            task_key, _ = self._task_info(run_dir, claim["task_id"])
            if kind == "recon":
                return {
                    "schema_version": "2.1",
                    "task_id": claim["task_id"],
                    "attempt_id": claim["attempt_id"],
                    "kind": "recon",
                    "coverage": [],
                    "records": [],
                    "overflow": [],
                }
            if kind == "hunt":
                is_cont = task_key.startswith("cont:skip:")
                if is_cont:
                    seen_cont_tasks.append(task_key)
                return {
                    "schema_version": "2.1",
                    "task_id": claim["task_id"],
                    "attempt_id": claim["attempt_id"],
                    "kind": "hunt",
                    "coverage": [],
                    "records": [],
                    "skipped_ranges": [
                        {"path": "src/loader.py", "line_start": 1, "line_end": 4, "reason": "context cap"}
                    ],
                    "unexamined_categories": (
                        [{"category": "ssrf", "reason": "context limit"}]
                        if not is_cont
                        else []
                    ),
                    "overflow": [],
                }
            return {
                "schema_version": "2.1",
                "task_id": claim["task_id"],
                "attempt_id": claim["attempt_id"],
                "kind": kind,
                "coverage": [],
                "records": [],
                "overflow": [],
            }

        summary = self.app.run(run_dir, run_id=run_id, host="claude", driver_adapter=_StubAdapter(), execute_fn=execute_fn)
        self.assertEqual(summary["dispatch"]["failed"], 0, summary["dispatch"])
        self.assertEqual(summary["dispatch"]["stop_reason"], "queue_drained")
        self.assertEqual(len(seen_cont_tasks), 1, "skipped_ranges may trigger at most 1 cont:skip retry")

        gap_kinds = self._gap_kinds(run_dir, run_id)
        self.assertIn("unexamined_categories", gap_kinds)
        self.assertIn("skipped_ranges", gap_kinds)

        fin = self.app.finalize(run_id, run_dir)
        self.assertEqual(fin["final_state"], "incomplete")

    # ---------------------------------------------- enable_s4 (SandboxUnavailable + E2->E3 prove)
    def test_enable_s4_sandbox_unavailable_keeps_e2_and_valid_sandbox_upgrades_e3(self):
        target = self._init_target("s4")
        def make_exec_fn(run_dir: Path):
            snapshot_dir = run_dir / "snapshot"
            snap_id = json.loads((snapshot_dir / "manifest.json").read_text(encoding="utf-8"))["snapshot_id"]
            file_sha = _file_sha(snapshot_dir, "src/loader.py")
            anchor = {
                "snapshot_id": snap_id,
                "path": "src/loader.py",
                "line_start": 3,
                "line_end": 4,
                "file_sha256": file_sha,
                "symbol": "pickle.loads",
            }
            cand_id = "cand-s4-001"
            emitted_candidate = {
                "schema_version": "2.1",
                "candidate_id": cand_id,
                "issue": "CWE-502",
                "guard_analysis": "no deserialization guard observed",
                "impact_claim": "Untrusted bytes reach pickle.loads allowing arbitrary code execution",
                "open_questions": [],
                "source": {
                    "path": "src/loader.py",
                    "line": 3,
                    "symbol": "raw_bytes",
                    "kind": "parameter",
                    "control": "untrusted",
                },
                "sink": {
                    "path": "src/loader.py",
                    "line": 4,
                    "symbol": "pickle.loads",
                    "kind": "deserialization",
                    "effect": "arbitrary code execution",
                },
                "steps": [
                    {"path": "src/loader.py", "line": 3, "role": "source", "note": "untrusted bytes parameter"},
                    {"path": "src/loader.py", "line": 4, "role": "sink", "note": "passed straight to pickle.loads"},
                ],
                "provenance": {"hunt_tasks": []},
            }
            hunt_attempt_by_task = {}

            def execute_fn(claim):
                kind = claim["kind"]
                tkey, spec = self._task_info(run_dir, claim["task_id"])
                unit_obj = spec.get("unit") or {}
                cov = (
                    [{
                        "schema_version": "2.1",
                        "snapshot_id": snap_id,
                        "unit_id": unit_obj["unit_id"],
                        "dimension": "observed_read",
                        "source": "worker",
                        "ranges": unit_obj.get("ranges") or [{"path": "src/loader.py", "line_start": 1, "line_end": 4}],
                        "confidence": "exact",
                    }]
                    if unit_obj.get("unit_id")
                    else []
                )
                if kind == "hunt":
                    hunt_attempt_by_task[claim["task_id"]] = claim["attempt_id"]
                    cand = dict(emitted_candidate)
                    cand["provenance"] = {
                        "hunt_tasks": [claim["task_id"]],
                    }
                    return {
                        "schema_version": "2.1",
                        "task_id": claim["task_id"],
                        "attempt_id": claim["attempt_id"],
                        "kind": "hunt",
                        "coverage": cov,
                        "records": [cand],
                        "overflow": [],
                    }
                if kind == "verify":
                    cand = (spec.get("input") or {}).get("candidate") or emitted_candidate
                    if tkey.startswith("verify:second-opinion:"):
                        primary_f = dict((spec.get("input") or {}).get("finding") or {})
                        so_prov = dict(primary_f.get("provenance") or {})
                        so_prov["verify_tasks"] = list(so_prov.get("verify_tasks") or []) + [claim["task_id"]]
                        so_prov["verify_attempt_id"] = claim["attempt_id"]
                        primary_f["provenance"] = so_prov
                        return {
                            "schema_version": "2.1",
                            "task_id": claim["task_id"],
                            "attempt_id": claim["attempt_id"],
                            "kind": "verify",
                            "coverage": [],
                            "records": [primary_f],
                            "overflow": [],
                        }
                    htask = ((cand.get("provenance") or {}).get("hunt_tasks") or [""])[0]
                    finding = Verifier().create_finding_from_candidate(
                        cand,
                        "confirmed",
                        claim["task_id"],
                        impact=4,
                        exploitability=3,
                        impact_why="Arbitrary Python object instantiation yields RCE",
                        exploitability_why="Direct untrusted bytes parameter reaches pickle.loads",
                        remediation={"change": "Replace pickle with json", "regression_test": "Reject binary payload"},
                        verify_attempt_id=claim["attempt_id"],
                        hunt_attempt_id=hunt_attempt_by_task.get(htask, "att-hunt"),
                    )
                    finding["languages"] = ["python"]
                    finding["anchors"] = [anchor]
                    finding["guards"] = [{"mechanism": "none observed on path", "status": "not_found"}]
                    return {
                        "schema_version": "2.1",
                        "task_id": claim["task_id"],
                        "attempt_id": claim["attempt_id"],
                        "kind": "verify",
                        "coverage": [],
                        "records": [finding],
                        "overflow": [],
                    }
                return {
                    "schema_version": "2.1",
                    "task_id": claim["task_id"],
                    "attempt_id": claim["attempt_id"],
                    "kind": kind,
                    "coverage": cov,
                    "records": [],
                    "overflow": [],
                }

            return execute_fn

        # Subtest A: SandboxUnavailableError keeps finding at E2 & records s4_sandbox_unavailable gap
        run_unavail = self.tmp / "run-s4-unavail"
        with mock.patch("auditkit.inventory.slicer.MIN_BATCH_TOKENS", 1):
            prep_a = self.app.prepare(target, run_unavail, _make_config(target, run_unavail, enable_s4=True))
        res_a = self.app.run(
            run_unavail,
            run_id=prep_a["run_id"],
            host="claude",
            driver_adapter=_StubAdapter(),
            execute_fn=make_exec_fn(run_unavail),
            enable_s4=True,
            s4_sandbox_cfg=None,
        )
        self.assertEqual(res_a["dispatch"]["failed"], 0, res_a["dispatch"])
        self.assertTrue(res_a["enable_s4"])
        self.assertEqual(len(res_a["s4_results"]), 1)
        self.assertEqual(res_a["s4_results"][0]["status"], "sandbox_unavailable")
        self.assertEqual(res_a["s4_results"][0]["evidence_level"], "E2")
        self.assertIn("s4_sandbox_unavailable", self._gap_kinds(run_unavail, prep_a["run_id"]))

        # Subtest B: Valid 4-check OS sandbox upgrades E2 -> E3 & writes prove artifact + adjudicated finding
        run_ok = self.tmp / "run-s4-ok"
        sandbox_tmp = self.tmp / "s4-isolated-tmp"
        sandbox_tmp.mkdir()
        with mock.patch("auditkit.inventory.slicer.MIN_BATCH_TOKENS", 1):
            prep_b = self.app.prepare(target, run_ok, _make_config(target, run_ok, enable_s4=True))
        res_b = self.app.run(
            run_ok,
            run_id=prep_b["run_id"],
            host="claude",
            driver_adapter=_StubAdapter(),
            execute_fn=make_exec_fn(run_ok),
            enable_s4=True,
            s4_sandbox_cfg={
                "no_network": True,
                "readonly_target": True,
                "tmpdir_only": True,
                "tmpdir": str(sandbox_tmp),
                "timeout_seconds": 5,
                "max_memory_mb": 256,
                "command": [sys.executable, "-c", "print('exploit reproduced')"],
            },
        )
        self.assertEqual(len(res_b["s4_results"]), 1)
        s4_item = res_b["s4_results"][0]
        self.assertEqual(s4_item["status"], "proved")
        self.assertEqual(s4_item["evidence_level"], "E3")
        fid = s4_item["finding_id"]
        prove_files = list((run_ok / "prove").glob("prv-*.json"))
        self.assertEqual(len(prove_files), 1)
        adj_file = run_ok / "findings" / f"adjudicated-s4-{fid}.json"
        self.assertTrue(adj_file.is_file())
        adj_records = json.loads(adj_file.read_text(encoding="utf-8"))
        self.assertEqual(adj_records[0]["evidence_level"], "E3")

        fin_b = self.app.finalize(prep_b["run_id"], run_ok)
        self.assertEqual(fin_b["final_state"], "complete", fin_b)

    # ---------------------------------------------------- --link-prior-run snapshot validation
    def test_link_prior_run_rejects_mismatched_snapshot_and_accepts_matching_chain(self):
        target1 = self._init_target("prior1")
        target2 = self._init_target("prior2")
        (target2 / "src" / "extra.py").write_text("x = 1\n", encoding="utf-8")

        run1 = self.tmp / "run-prior1"
        cfg1 = self.tmp / "cfg1.json"
        cfg1.write_text(json.dumps(_make_config(target1, run1)), encoding="utf-8")
        prep1_proc = _run_cli(["prepare", "--target", str(target1), "--run-dir", str(run1), "--config", str(cfg1)])
        self.assertEqual(prep1_proc.returncode, 0, prep1_proc.stderr)
        snap1 = json.loads(prep1_proc.stdout)["value"]["snapshot_id"]

        chain_file = run1 / "candidates" / "chain-export.json"
        chain_file.parent.mkdir(parents=True, exist_ok=True)
        chain_doc = {
            "schema_version": "2.1",
            "run_id": "run-prior-1",
            "snapshot_id": snap1,
            "chains": [{
                "finding_id": "F-PRIOR",
                "fingerprint": {"digest": "abc123"},
            }],
        }
        chain_file.write_text(json.dumps(chain_doc), encoding="utf-8")

        # Mismatched target -> SnapshotDriftError (exit 2)
        run2 = self.tmp / "run-prior2-mismatch"
        cfg2 = self.tmp / "cfg2.json"
        cfg2.write_text(json.dumps(_make_config(target2, run2)), encoding="utf-8")
        mismatch_proc = _run_cli([
            "prepare", "--target", str(target2), "--run-dir", str(run2), "--config", str(cfg2),
            "--link-prior-run", str(run1),
        ])
        self.assertEqual(mismatch_proc.returncode, 1)
        err = json.loads(mismatch_proc.stdout)["error"]
        self.assertEqual(err["code"], "SNAPSHOT_DRIFT")

        # Matching chain snapshot succeeds and RatingEngine preserves provenance
        run3 = self.tmp / "run-prior3-match"
        cfg3 = self.tmp / "cfg3.json"
        cfg3.write_text(json.dumps(_make_config(target1, run3)), encoding="utf-8")
        match_proc = _run_cli([
            "prepare", "--target", str(target1), "--run-dir", str(run3), "--config", str(cfg3),
            "--snapshot-from", str(run1), "--link-prior-run", str(chain_file),
        ])
        self.assertEqual(match_proc.returncode, 0, match_proc.stderr)
        linked = RatingEngine.link_prior_run_chains(
            [{"fingerprint": {"digest": "abc123"}}],
            chain_doc,
            current_snapshot_id=snap1,
        )
        self.assertEqual(linked[0]["provenance"]["prior_run_ref"], f"run-prior-1:{snap1}")
        with self.assertRaises(SnapshotDriftError):
            RatingEngine.link_prior_run_chains([], chain_doc, current_snapshot_id="snp-other")

    # ---------------------------------------------------- link-prior-run ingestion e2e
    def test_link_prior_run_enqueues_verify_prior_tasks(self):
        """STR21-043 / SDR21-030: matched-snapshot ingestion really dispatches
        verify:prior tasks (initial E1) instead of silently dropping the
        prior chains (the pre-P0 dead path)."""
        target1 = self._init_target("prior-ing1")
        run1 = self.tmp / "run-prior-ing1"
        cfg1 = self.tmp / "cfg-prior-ing1.json"
        cfg1.write_text(json.dumps(_make_config(target1, run1)), encoding="utf-8")
        prep1 = _run_cli(["prepare", "--target", str(target1), "--run-dir", str(run1), "--config", str(cfg1)])
        self.assertEqual(prep1.returncode, 0, prep1.stderr)
        snap1 = json.loads(prep1_proc_stdout(prep1))["value"]["snapshot_id"]

        chain_file = run1 / "candidates" / "chain-export.json"
        chain_file.parent.mkdir(parents=True, exist_ok=True)
        chain_doc = {
            "schema_version": "2.1",
            "run_id": "run-prior-ing1",
            "snapshot_id": snap1,
            "chains": [{
                "finding_id": "F-PRIOR-ING",
                "fingerprint": {"digest": "ing123"},
                "candidate_id": "cand-prior-ing",
                "issue": "prior cross-run chain",
                "source": {"path": "src/loader.py", "line": 1, "symbol": "load", "kind": "param"},
                "sink": {"path": "src/loader.py", "line": 2, "symbol": "exec", "kind": "rce"},
                "steps": [{"path": "src/loader.py", "line": 1, "role": "source", "note": "n"}],
            }],
        }
        chain_file.write_text(json.dumps(chain_doc), encoding="utf-8")

        target2 = self._init_target("prior-ing2")
        run2 = self.tmp / "run-prior-ing2"
        cfg2 = self.tmp / "cfg-prior-ing2.json"
        cfg2.write_text(json.dumps(_make_config(target2, run2)), encoding="utf-8")
        prep2 = _run_cli([
            "prepare", "--target", str(target2), "--run-dir", str(run2), "--config", str(cfg2),
            "--snapshot-from", str(run1), "--link-prior-run", str(chain_file),
        ])
        self.assertEqual(prep2.returncode, 0, prep2.stderr)

        from auditkit.ledger.db import get_db_connection

        conn = get_db_connection(run2 / "events.db")
        try:
            rows = conn.execute(
                "SELECT task_key, kind, spec_json FROM tasks WHERE run_id IN "
                "(SELECT run_id FROM runs) AND task_key LIKE 'verify:prior:%'"
            ).fetchall()
        finally:
            conn.close()
        self.assertEqual(len(rows), 1)
        spec = json.loads(rows[0]["spec_json"])
        self.assertEqual(spec.get("prior_evidence_level"), "E1")
        # The carried candidate carries the prior-run provenance marker.
        cand = (spec.get("input") or {}).get("candidate") or {}
        prov = cand.get("provenance") or {}
        self.assertIn("prior_run_ref", json.dumps(prov))

    # ---------------------------------------------------- submit --status failed
    def test_submit_status_failed_reports_requeues_and_quarantines(self):
        """SDR21-011 / SD §3.2: in-session workers can report attempt failures.

        Retryable failure requeues the task (claimable again, generation bumps);
        --no-retry quarantines with an honest coverage gap; --dry-run mutates nothing;
        failing an already-submitted attempt is rejected.
        """
        from auditkit.ledger.db import get_db_connection
        from auditkit.ledger.task_queue import TaskQueue

        target = self._init_target("failrep")
        run_dir = self.tmp / "run-failrep"
        cfg = self.tmp / "cfg-failrep.json"
        cfg.write_text(json.dumps(_make_config(target, run_dir)), encoding="utf-8")
        prep = _run_cli(["prepare", "--target", str(target), "--run-dir", str(run_dir), "--config", str(cfg)])
        self.assertEqual(prep.returncode, 0, prep.stderr)
        snapshot_id = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))["snapshot_id"]

        conn = get_db_connection(run_dir / "events.db")
        try:
            run_id = conn.execute("SELECT run_id FROM runs").fetchone()["run_id"]
            queue = TaskQueue(conn)
            spec = {
                "schema_version": "2.1",
                "task_kind": "hunt",
                "snapshot_id": snapshot_id,
                "unit": {"unit_id": "u-fail", "ranges": []},
            }
            tid = queue.enqueue(run_id, "hunt:u-fail", "hunt", spec)
            offer = queue.claim(tid, mode="in_session", run_dir=run_dir)
            attempt_id = offer["attempt_id"]
        finally:
            conn.close()

        # dry-run: reports without mutating the attempt
        dry = _run_cli([
            "submit", "--run-dir", str(run_dir), "--attempt", attempt_id,
            "--status", "failed", "--reason", "boom", "--dry-run",
        ])
        self.assertEqual(dry.returncode, 0, dry.stderr)
        dry_doc = json.loads(dry.stdout)["value"]
        self.assertTrue(dry_doc["dry_run"])
        self.assertEqual(dry_doc["task_state"], "claimed")

        # real failure: task requeued as 'failed'
        rep = _run_cli([
            "submit", "--run-dir", str(run_dir), "--attempt", attempt_id,
            "--status", "failed", "--reason", "boom",
        ])
        self.assertEqual(rep.returncode, 0, rep.stderr)
        doc = json.loads(rep.stdout)["value"]
        self.assertEqual(doc["task_state"], "failed")
        self.assertTrue(doc["retryable"])

        # retryable failure is claimable again (generation bump), then --no-retry quarantines
        conn = get_db_connection(run_dir / "events.db")
        try:
            queue = TaskQueue(conn)
            offers = queue.next_batch(run_id, 50, mode="in_session", run_dir=run_dir)
            target_offer = next(o for o in offers if o["task_id"] == doc["task_id"])
            self.assertGreater(target_offer["generation"], 1)
            attempt2 = target_offer["attempt_id"]
        finally:
            conn.close()
        quar = _run_cli([
            "submit", "--run-dir", str(run_dir), "--attempt", attempt2,
            "--status", "failed", "--no-retry",
        ])
        self.assertEqual(quar.returncode, 0, quar.stderr)
        qdoc = json.loads(quar.stdout)["value"]
        self.assertEqual(qdoc["task_state"], "quarantined")

        # failing an already-submitted attempt is rejected
        conn = get_db_connection(run_dir / "events.db")
        try:
            queue = TaskQueue(conn)
            tid2 = queue.enqueue(run_id, "hunt:u-fail2", "hunt", spec)
            offer2 = queue.claim(tid2, mode="in_session", run_dir=run_dir)
            valid = json.dumps({
                "schema_version": "2.1",
                "task_id": offer2["task_id"],
                "attempt_id": offer2["attempt_id"],
                "kind": "hunt",
                "coverage": [],
                "records": [],
                "overflow": [],
            })
            queue.submit(offer2["attempt_id"], valid, mode="in_session", run_dir=run_dir)
            done_attempt = offer2["attempt_id"]
        finally:
            conn.close()
        bad = _run_cli([
            "submit", "--run-dir", str(run_dir), "--attempt", done_attempt,
            "--status", "failed",
        ])
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(json.loads(bad.stdout)["error"]["code"], "INVALID_INPUT")

    # ---------------------------------------------------- resume tamper -> corrupt & salvage artifact verify
    def test_resume_tampering_marks_corrupt_enabling_salvage(self):
        """SDR21-021 / SDR21-020: snapshot tamper found at resume marks `corrupt`.

        Without the transition the tampered run would stay `paused` forever and
        the documented `resume --salvage` recovery entry would be unreachable.
        """
        target = self._init_target("rstamper")
        run_dir = self.tmp / "run-resume-tamper"
        prep = self.app.prepare(target, run_dir, _make_config(target, run_dir))
        run_id = prep["run_id"]

        from auditkit.ledger.db import get_db_connection
        from auditkit.ledger.event_store import EventStore

        conn = get_db_connection(run_dir / "events.db")
        try:
            EventStore(conn).transition_state(run_id, "active", reason="test")
            EventStore(conn).transition_state(run_id, "paused", reason="test")
        finally:
            conn.close()

        snap_file = run_dir / "snapshot" / "src" / "loader.py"
        original = snap_file.read_bytes()
        snap_file.write_bytes(original + b"# tampered\n")

        from auditkit.contracts.errors import CorruptRunError

        with self.assertRaises(CorruptRunError):
            self.app.resume(run_id, run_dir=run_dir)

        conn = get_db_connection(run_dir / "events.db")
        try:
            state = conn.execute("SELECT state FROM runs WHERE run_id = ?", (run_id,)).fetchone()["state"]
        finally:
            conn.close()
        self.assertEqual(state, "corrupt")

        # Restore content: salvage replay now succeeds -> incomplete(salvaged_from_corrupt)
        snap_file.write_bytes(original)
        res = self.app.resume(run_id, run_dir=run_dir, salvage=True)
        self.assertEqual(res["state"], "incomplete")
        self.assertTrue(res["salvaged_from_corrupt"])

        status_view = self.app.status(run_id, run_dir=run_dir)
        self.assertEqual(status_view["state"], "incomplete")

    def test_salvage_verifies_artifacts_and_stays_corrupt_on_mismatch(self):
        """SDR21-020: salvage verifies referenced artifact SHA-256 before replay."""
        from auditkit.ledger.artifacts import ArtifactManager
        from auditkit.ledger.db import get_db_connection
        from auditkit.ledger.event_store import EventStore

        target = self._init_target("salvart")
        run_dir = self.tmp / "run-salvage-artifact"
        prep = self.app.prepare(target, run_dir, _make_config(target, run_dir))
        run_id = prep["run_id"]

        conn = get_db_connection(run_dir / "events.db")
        try:
            store = EventStore(conn)
            store.transition_state(run_id, "active", reason="test")
            store.transition_state(run_id, "paused", reason="test")
            art = ArtifactManager(run_dir, conn)
            art.publish_artifact(
                run_id, "worker_result", "tasks/task-x/result.json",
                b'{"schema_version": "2.1"}',
            )
            # Tamper the artifact file AFTER publication (digest now mismatched).
            art_file = run_dir / "tasks" / "task-x" / "result.json"
            art_file.write_bytes(b'{"schema_version": "2.1", "evil": true}')
            # paused -> corrupt is a registered transition (resume-time tamper entry).
            store.transition_state(run_id, "corrupt", reason="test setup")
        finally:
            conn.close()

        from auditkit.contracts.errors import CorruptRunError

        with self.assertRaises(CorruptRunError):
            self.app.resume(run_id, run_dir=run_dir, salvage=True)

        conn = get_db_connection(run_dir / "events.db")
        try:
            state = conn.execute("SELECT state FROM runs WHERE run_id = ?", (run_id,)).fetchone()["state"]
        finally:
            conn.close()
        self.assertEqual(state, "corrupt")

    # ---------------------------------------------------- finalize snapshot tamper defense
    def test_finalize_detects_snapshot_tampering_and_marks_corrupt(self):
        target = self._init_target("tamper")
        run_dir = self.tmp / "run-tamper"
        prep = self.app.prepare(target, run_dir, _make_config(target, run_dir))
        run_id = prep["run_id"]
        self.app.activate(run_id, run_dir)

        snap_file = run_dir / "snapshot" / "src" / "loader.py"
        snap_file.write_text("# tampered\n", encoding="utf-8")

        with self.assertRaises(CorruptRunError):
            self.app.finalize(run_id, run_dir, findings=[])

        status_view = self.app.status(run_id, run_dir=run_dir)
        self.assertEqual(status_view["state"], "corrupt")

    # ---------------------------------------------------- finalize --adjudicate E1 -> E2 & schema checks
    def test_finalize_adjudicate_upgrades_e1_to_e2_and_validates_dossier_exports(self):
        target = self._init_target("adj")
        run_dir = self.tmp / "run-adj"
        with mock.patch("auditkit.inventory.slicer.MIN_BATCH_TOKENS", 1):
            prep = self.app.prepare(target, run_dir, _make_config(target, run_dir))
        run_id = prep["run_id"]
        snap_sha = _file_sha(run_dir / "snapshot", "src/loader.py")

        pending_finding = {
            "schema_version": "2.1",
            "run_id": run_id,
            "finding_id": "F-ADJ-01",
            "candidate_refs": ["cand-adj-1"],
            "title": "Unsafe pickle deserialization",
            "issue": "py-01",
            "languages": ["python"],
            "source": {"path": "src/loader.py", "line": 3, "symbol": "raw_bytes", "kind": "http_param"},
            "sink": {"path": "src/loader.py", "line": 4, "symbol": "pickle", "kind": "deserialization"},
            "steps": [
                {"path": "src/loader.py", "line": 3, "role": "source", "note": "Untrusted blob enters"},
                {"path": "src/loader.py", "line": 4, "role": "sink", "note": "pickle.loads executes payload"},
            ],
            "anchors": [
                {"path": "src/loader.py", "line_start": 3, "line_end": 4, "file_sha256": snap_sha, "symbol": "pickle"}
            ],
            "verdict": "needs_validation",
            "evidence_level": "E1",
            "blockers": ["missing_runtime_config"],
            "validation_plan": "Confirm whether endpoint accepts unauthenticated binary POST",
            "rating": {"impact": 2, "exploitability": 3, "validation_priority": "V2"},
            "provenance": {
                "candidates": ["cand-adj-1"],
                "hunt_tasks": ["task-hunt-1"],
                "hunt_attempt_ids": ["att-hunt-orig"],
                "verify_tasks": ["task-ver-1"],
                "verify_attempt_id": "att-ver-orig",
            },
        }
        pending_rejected = {
            "schema_version": "2.1",
            "run_id": run_id,
            "finding_id": "F-ADJ-02",
            "candidate_refs": ["cand-adj-2"],
            "title": "Candidate pending guard check",
            "issue": "py-02",
            "languages": ["python"],
            "source": {"path": "src/loader.py", "line": 3, "symbol": "load_user_blob", "kind": "http_param"},
            "sink": {"path": "src/loader.py", "line": 4, "symbol": "loads", "kind": "deserialization"},
            "verdict": "needs_validation",
            "evidence_level": "E1",
            "blockers": ["missing_runtime_config"],
            "validation_plan": "Verify WAF / HMAC gate config",
            "provenance": {
                "candidates": ["cand-adj-2"],
                "hunt_attempt_ids": ["att-hunt-2"],
                "verify_attempt_id": "att-ver-2",
            },
        }

        def exec_drain(c):
            tkey = c.get("task_key", "")
            kind = c.get("kind") or "hunt"
            if kind == "verify" or tkey.startswith("verify:"):
                return {
                    "schema_version": "2.1",
                    "task_id": c["task_id"],
                    "attempt_id": c["attempt_id"],
                    "kind": "verify",
                    "coverage": [],
                    "records": [],
                    "overflow": [],
                }
            return {
                "schema_version": "2.1",
                "task_id": c["task_id"],
                "attempt_id": c["attempt_id"],
                "kind": kind,
                "coverage": [],
                "records": [],
                "overflow": [],
            }

        self.app.run(run_dir, run_id=run_id, host="claude", driver_adapter=_StubAdapter(), execute_fn=exec_drain)
        with get_db_connection(run_dir / "events.db") as conn:
            ArtifactManager(run_dir, conn).publish_artifact(
                run_id,
                "findings",
                "findings/verified-initial.json",
                json.dumps([pending_finding, pending_rejected]).encode("utf-8"),
            )
        fin1 = self.app.finalize(run_id, run_dir)
        self.assertEqual(fin1["report_generation_id"], 1)

        # CLI --adjudicate batch: upgrade F-ADJ-01 -> E2 confirmed, reject F-ADJ-02 -> E2 rejected
        adj_file = self.tmp / "adjudications.json"
        adj_file.write_text(
            json.dumps({
                "adjudications": [
                    {
                        "finding_id": "F-ADJ-01",
                        "verdict": "confirmed",
                        "external_facts": "Production gateway forwards raw unauthenticated POST body directly",
                        "rating": {
                            "impact": 2,
                            "exploitability": 3,
                            "factor_reasons": {
                                "impact_why": "Restricted sandbox worker compromise",
                                "exploitability_why": "Confirmed unauthenticated path behind reverse proxy",
                            },
                        },
                    },
                    {
                        "finding_id": "F-ADJ-02",
                        "verdict": "rejected",
                        "evidence_level": "E2",
                        "external_facts": "Endpoint blocked at ingress proxy",
                    },
                ]
            }),
            encoding="utf-8",
        )
        proc = _run_cli(["finalize", "--run-dir", str(run_dir), "--adjudicate", str(adj_file)])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        fin2 = json.loads(proc.stdout)["value"]
        self.assertEqual(fin2["final_state"], "complete", fin2)
        self.assertEqual(fin2["report_generation_id"], 2)

        published = {f["finding_id"]: f for f in json.loads((run_dir / "report" / "findings.json").read_text())}
        self.assertEqual(published["F-ADJ-01"]["verdict"], "confirmed")
        self.assertEqual(published["F-ADJ-01"]["evidence_level"], "E2")
        self.assertNotEqual(published["F-ADJ-01"]["provenance"]["verify_attempt_id"], "att-ver-orig")
        self.assertEqual(published["F-ADJ-01"]["evidence_history"][-1]["from_level"], "E1")
        self.assertEqual(published["F-ADJ-01"]["evidence_history"][-1]["to_level"], "E2")
        self.assertEqual(published["F-ADJ-01"]["rating"]["final_urgency"], "P2")

        self.assertEqual(published["F-ADJ-02"]["verdict"], "rejected")
        self.assertEqual(published["F-ADJ-02"]["evidence_level"], "E2")
        self.assertTrue(published["F-ADJ-02"]["counter_evidence"]["anchors"])

        # Dossier export schema compliance (live portable.json, report --export portable/chains, render_export)
        dossier_schema = load_schema("dossier_export", SKILL_DIR / "schemas")
        validator = SchemaValidator(dossier_schema)

        portable_disk = json.loads((run_dir / "skill-review" / "portable.json").read_text(encoding="utf-8"))
        self.assertEqual(validator.validate(portable_disk), [])
        self.assertGreater(portable_disk["revision"], 0)
        self.assertEqual(portable_disk["report_generation_id"], 2)

        rep_portable = self.app.report(run_dir, run_id=run_id, export="portable")["export_data"]
        self.assertEqual(validator.validate(rep_portable), [])
        rep_chains = self.app.report(run_dir, run_id=run_id, export="chains")["export_data"]
        self.assertEqual(validator.validate(rep_chains), [])
        self.assertEqual(len(rep_chains["chains"]), 2)

        with get_db_connection(run_dir / "events.db") as conn:
            gen = ReportGenerator(run_id, prep["snapshot_id"], "complete", ArtifactManager(run_dir, conn), revision=7)
            rendered_portable = gen._build_portable_skill_review(
                [], {}, {}, list(published.values()), report_generation_id=7
            )
            self.assertEqual(validator.validate(rendered_portable), [])
            self.assertEqual(rendered_portable["revision"], 7)

    # ---------------------------------------------------- HuntResultParser object unexamined_categories
    def test_driver_execute_fn_never_autofills_analysis_content_fields(self):
        """SDR21-013 red line: driver framing binds attribution fields only.

        A worker receipt omitting analysis content (`records`/`coverage`/`overflow`)
        must reach queue.submit UNFILLED so the schema rejects it as a retryable
        format error -- never silently repaired into a fabricated empty receipt.
        """
        from auditkit.contracts.errors import ValidationRejected
        from auditkit.ledger.budget import BudgetLedger
        from auditkit.ledger.db import Ledger, init_database
        from auditkit.ledger.event_store import EventStore
        from auditkit.ledger.task_queue import TaskQueue

        service = AuditAppService(SKILL_DIR)
        claim = {
            "task_id": "task-9",
            "attempt_id": "att-9",
            "kind": "hunt",
            "packet_ref": "tasks/task-9/packet.json",
        }
        run_dir = Path(self.tmp) / "drv-nofill"
        run_dir.mkdir(parents=True, exist_ok=True)
        packet_dir = run_dir / "tasks" / "task-9"
        packet_dir.mkdir(parents=True, exist_ok=True)
        (packet_dir / "packet.json").write_text(
            json.dumps({"prompt_text": "fake hunt packet", "task_kind": "hunt"}),
            encoding="utf-8",
        )

        class _FakeAdapter:
            def execute_worker(self, prompt, attempt_id=None):
                # Deliberately omit records/coverage/overflow (contract violation);
                # the driver framing rebinds schema_version/task_id/attempt_id/kind.
                return {
                    "attempt_id": attempt_id,
                    "kind": "hunt",
                }, None

        execute_fn = service._make_driver_execute_fn(run_dir, _FakeAdapter())
        out, _usage = execute_fn(dict(claim))
        self.assertNotIn("records", out)
        self.assertNotIn("coverage", out)
        self.assertNotIn("overflow", out)
        # Attribution binding is still allowed (server-owned claim context).
        self.assertEqual(out["task_id"], "task-9")
        self.assertEqual(out["attempt_id"], "att-9")
        self.assertEqual(out["kind"], "hunt")

        # And the unfilled receipt is rejected by the ledger as a format error.
        db_path = run_dir / "events.db"
        init_database(db_path)
        ledger = Ledger(db_path)
        try:
            conn = ledger.conn
            store = EventStore(conn)
            store.create_run("run-nofill", "snp-nofill")
            store.transition_state("run-nofill", "ready", "test")
            BudgetLedger(conn).init_three_buckets(
                "run-nofill", bucket_1_hunt=2, bucket_2_verify=2, bucket_3_escalate=0
            )
            queue = TaskQueue(conn)
            tid = queue.enqueue(
                "run-nofill",
                "hunt:u-9",
                "hunt",
                {
                    "schema_version": "2.1",
                    "task_kind": "hunt",
                    "snapshot_id": "snp-nofill",
                    "unit": {"unit_id": "u-9", "ranges": []},
                },
            )
            offer = queue.claim(tid, mode="driver", run_dir=run_dir)
            with self.assertRaises(ValidationRejected):
                queue.submit(
                    offer["attempt_id"],
                    json.dumps(out),
                    mode="driver",
                    run_dir=run_dir,
                )
            self.assertTrue((run_dir / "tasks" / str(tid) / "validation.json").is_file())
        finally:
            ledger.close()

    def test_hunt_parser_harvest_handles_object_and_string_unexamined_categories(self):
        parser = HuntResultParser()
        harvested = parser.harvest({
            "task_id": "t-harvest",
            "skipped_ranges": [
                {"path": "src/a.py", "line_start": 10, "line_end": 50, "reason": "char budget"}
            ],
            "unexamined_categories": [
                {"category": "deserialization", "reason": "minified bundle"},
                "ssrf",
            ],
        })
        self.assertEqual(len(harvested["retry_specs"]), 1)
        gaps = harvested["analysis_gaps"]
        self.assertEqual([g["category"] for g in gaps], ["deserialization", "ssrf"])
        self.assertIn("minified bundle", gaps[0]["reason"])



class TestSdr2138LedgerAggregations(unittest.TestCase):
    """SDR21-038 wiring: attempt-loss stats + cited-card collection from a real ledger."""

    def _db_with_tasks(self):
        import json as _json
        from auditkit.ledger.db import get_db_connection, init_database
        import tempfile
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        db_path = Path(td.name) / "events.db"
        conn = get_db_connection(db_path)
        init_database(str(db_path))
        run_id = "run-loss-01"
        conn.execute(
            "INSERT INTO runs (run_id, snapshot_id, state, schema_version, skill_version, "
            "knowledge_version, coverage_strategy, enable_s4, salvaged_from_corrupt, "
            "report_generation_id, config_ref, revision, created_at, updated_at) "
            "VALUES (?, 'snp-x', 'complete', '2.1', '2.1.0', '2.1.0', 'exhaustive', 0, 0, 0, 'run.json', 0, 'now', 'now')",
            (run_id,),
        )
        def _task(tid, state, kind="hunt"):
            conn.execute(
                "INSERT INTO tasks (task_id, run_id, task_key, kind, bucket_id, state, priority, generation, spec_digest, spec_json) "
                "VALUES (?, ?, ?, ?, 'bucket_1_hunt', ?, 1.0, 0, 'd', '{}')",
                (tid, run_id, f"key-{tid}", kind, state),
            )
        def _attempt(att, tid, receipt=None, gen=1):
            conn.execute(
                "INSERT INTO attempts (attempt_id, task_id, generation, mode, status, token_digest, expires_at, receipt_json) "
                "VALUES (?, ?, ?, 'driver', 'submitted', 'sha', 'driver-no-lease', ?)",
                (att, tid, gen, _json.dumps(receipt) if receipt else None),
            )
        _task("t1", "done"); _attempt("a1", "t1")                       # done, 1 attempt
        _task("t2", "done"); _attempt("a2", "t2"); _attempt("a3", "t2", gen=2)  # redo: retried then done
        _task("t3", "quarantined"); _attempt("a4", "t3")                 # quarantined
        _task("t4", "pending")                                           # not executed
        _task("t5", "done", kind="hunt"); _attempt(
            "a5", "t5", {"cards_cited": ["py-01", "other:tagx", "py-01"]})
        conn.commit()
        return conn, run_id

    def test_attempt_loss_stats_counts_retried_redo_quarantine(self):
        conn, run_id = self._db_with_tasks()
        try:
            stats = AuditAppService._attempt_loss_stats(conn, run_id)
        finally:
            conn.close()
        self.assertEqual(stats["executed_tasks"], 4)      # t1 t2 t3 t5
        self.assertEqual(stats["retried_tasks"], 1)       # t2
        self.assertEqual(stats["redo_tasks"], 1)          # t2 done after retry
        self.assertEqual(stats["quarantined_tasks"], 1)   # t3

    def test_collect_cited_cards_dedups_and_counts_other_tags(self):
        conn, run_id = self._db_with_tasks()
        try:
            cited, other_tag = AuditAppService._collect_cited_cards(conn, run_id)
        finally:
            conn.close()
        self.assertEqual(cited, {"py-01"})
        self.assertEqual(other_tag, 1)


if __name__ == "__main__":
    unittest.main()
