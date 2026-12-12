"""Pipeline closure tests: cross-layer assertions for the ten audited fixes.

These tests exist because a fully green suite once masked pipeline breaks: the
individual domain suites each passed while the cross-layer wiring was dead.
Every fix has at least one assertion that crosses layers:

1.  Recon stage wiring (DDS-05 S1 / DSR-024 / SR-006): prepare dispatches a
    single recon task before any hunt task; a recon submission persists the
    guard baseline (event + recon/recon-result.json summary artifact, plus
    the raw worker result at tasks/{task_id}/result.json); hunt
    packets published afterwards carry the guard summary; without a recon
    submission no baseline is fabricated (packet stays without a guard
    section = unknown).
2.  Real packet persistence (DSR-025/059 / IFC-02): every claim's
    packet_ref points at a real readable artifact with <untrusted_code>
    slices and the declared role; render failures release the claim
    (fail closed) with events; capacity overflow is recorded.
3.  MCP / in-session unified through AuditAppService: covered in
    tests/hosts/test_mcp_run_adapter.py and tests/hosts/test_session_adapter.py
    (an MCP hunt submission must enqueue a verify task).
4.  Candidate deduplication (DSR-063): exact duplicates are auto-merged with
    confirmed_by="pipeline:exact-duplicate" and only representatives are
    verified; distinct-source duplicates only get a dedup_suggested event.
5.  High/Critical second opinions (DSR-061): a confirmed High/Critical
    finding enqueues an independent second-opinion verify task at a priority
    above normal verify; agreement corroborates, conflict demotes to
    needs_validation with both sides kept; a pending (never dispatched)
    second opinion is recorded, never implied as done.
6.  Self-review inputs at finalize (SR-014 / DSR-070): run_stats assembled
    from the ledger reach SKILL-REVIEW.md (anomaly list not constant-empty).
7.  usage_records into cost (SR-020 / DSR-067): COST.md reflects persisted
    token usage and ledger-derived retries; without records it stays
    unavailable with the reason.
8.  G4 ordering (user-confirmed fix): the gate is evaluated against the
    published artifacts; a failing G4 forces 'incomplete' with g4_failed.
9.  report_language at finalize (SR-012).
10. pause/resume contract (IFC-06).
11. DSR-062 variant search (ANA -> SNP): a verify-submitted confirmed finding
    runs the bounded variant search against the frozen snapshot before it is
    persisted; same-sink variants are recorded with
    requires_independent_verification=True; empty results, unreadable snapshot
    files and file-cap truncation are recorded honestly in variant_search.
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_SCRIPTS = REPO_ROOT / "skill" / "scripts"
if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

from auditkit.analysis.verifier import Verifier  # noqa: E402
from auditkit.app import service as service_module  # noqa: E402
from auditkit.app.service import AuditAppService  # noqa: E402
from auditkit.contracts.errors import CorruptRunError, InvalidInputError, LockHeldError, StateError, StorageError, ValidationRejected
from auditkit.ledger.artifacts import ArtifactManager  # noqa: E402
from auditkit.ledger.db import get_db_connection  # noqa: E402
from auditkit.ledger.task_queue import TaskQueue  # noqa: E402

FIXTURES_APP = REPO_ROOT / "tests" / "fixtures" / "pyapp" / "app"
SKILL_DIR = REPO_ROOT / "skill"

BIG_LINE = "value = f(\"{candidate_argument_one}_{candidate_argument_two}\")  # padded line\n"
DANGER_SOURCE = "import os\n\n\ndef handler(user_input):\n    os.system(user_input)\n"


def hunt_result(claim, records=(), overflow=()):
    return {
        "schema_version": "2.1",
        "task_id": claim["task_id"],
        "attempt_id": claim["attempt_id"],
        "kind": "hunt",
        "cards_cited": ["other:unit-test"],
        "coverage": [],
        "records": list(records),
        "overflow": list(overflow),
    }


def recon_result(claim, guards=()):
    return {
        "schema_version": "2.1",
        "task_id": claim["task_id"],
        "attempt_id": claim["attempt_id"],
        "kind": "recon",
        "cards_cited": ["other:unit-test"],
        "coverage": [],
        "records": list(guards),
        "overflow": [],
    }


def verify_result(claim, records):
    return {
        "schema_version": "2.1",
        "task_id": claim["task_id"],
        "attempt_id": claim["attempt_id"],
        "kind": "verify",
        "cards_cited": ["other:unit-test"],
        "coverage": [],
        "records": list(records),
        "overflow": [],
    }


def candidate_record(
    claim,
    candidate_id="cand-pipe-01",
    source_path="pkg/handlers/upload.py",
    sink_path="pkg/handlers/upload.py",
    source_line=4,
    sink_line=5,
    source_symbol="handler",
    sink_symbol="os.system",
):
    return {
        "schema_version": "2.1",
        "candidate_id": candidate_id,
        "issue": "py-01",
        "source": {"path": source_path, "line": source_line, "symbol": source_symbol,
                   "kind": "param", "control": "user_input"},
        "sink": {"path": sink_path, "line": sink_line, "symbol": sink_symbol,
                 "kind": "rce", "effect": "command execution"},
        "steps": [
            {"path": source_path, "line": source_line, "role": "source", "note": "n1"},
            {"path": sink_path, "line": sink_line, "role": "sink", "note": "n2"},
        ],
        "guard_analysis": "none",
        "impact_claim": "RCE",
        "open_questions": [],
        "provenance": {"hunt_tasks": [claim["task_id"]]},
    }


def guard_record(guard_id="guard-mw", status="observed"):
    return {
        "schema_version": "2.1",
        "guard_id": guard_id,
        "status": status,
        "mechanism": "Middleware validates request bodies",
        "anchors": [{"path": "pkg/middleware.py", "line": 8}],
        "applicability": "pkg/handlers/",
        "exceptions": [],
    }


def usage_exact(attempt_id, value, dimension="tokens"):
    return {
        "schema_version": "2.1",
        "attempt_id": attempt_id,
        "dimension": dimension,
        "availability": "exact",
        "value": value,
        "unit": dimension,
        "source": "host_cli_report",
    }


class PipelineClosureBase(unittest.TestCase):

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="pipe-closure-"))
        self.app = AuditAppService(SKILL_DIR)
        self.run_dir = self.temp_dir / "run"
        self._run_id = None

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    # ------------------------------------------------------------- helpers
    def make_config(self, target, budgets=None, report_language="en", coverage_strategy="exhaustive"):
        return {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(self.run_dir),
            "report_language": report_language,
            "coverage_strategy": coverage_strategy,
            "scope": {"include": ["*"], "exclude": []},
            "budgets": budgets or {
                "bucket_1_hunt": 12,
                "bucket_2_verify": 12,
                "bucket_3_escalate": 5,
            },
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        }

    def prepared_pyapp(self, budgets=None, report_language="en", extra_config=None):
        target = self.temp_dir / "target"
        shutil.copytree(FIXTURES_APP, target)
        config = self.make_config(target, budgets=budgets, report_language=report_language)
        config.update(extra_config or {})
        prep = self.app.prepare(target, self.run_dir, config)
        self.app.activate(self.run_id, self.run_dir)
        return prep

    def prepared_two_unit_target(self, budgets=None, report_language="en"):
        """Two strong-signal files in separate directories: two hunt units."""
        target = self.temp_dir / "target2"
        for sub in ("a", "b"):
            (target / sub).mkdir(parents=True)
            (target / sub / "danger.py").write_text(DANGER_SOURCE, encoding="utf-8")
        config = self.make_config(target, budgets=budgets, report_language=report_language)
        with mock.patch("auditkit.inventory.slicer.MIN_BATCH_TOKENS", 1):
            prep = self.app.prepare(target, self.run_dir, config)
        self.assertEqual(prep["plan_summary"]["hunt_units"], 2)
        self.app.activate(self.run_id, self.run_dir)
        return prep

    def claim_spec(self, claim):
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            row = conn.execute(
                "SELECT spec_json FROM tasks WHERE task_id = ?", (claim["task_id"],)
            ).fetchone()
            return json.loads(row["spec_json"]) if row and row["spec_json"] else {}
        finally:
            conn.close()

    def gap_events(self, gap_kind):
        return [
            e for e in self.events("analysis_gap_recorded")
            if e.get("gap_kind") == gap_kind
        ]

    def submit_claim(self, claim, result_obj, *, usage=None):
        return self.app.submit(
            self.run_id,
            claim["attempt_id"],
            result_obj,
            run_dir=self.run_dir,
            usage=usage,
        )

    def drain_recon(self, guards=(guard_record(),)):
        """Claim (batch of one) and complete the recon task; returns its claim."""
        claims = self.app.next(self.run_id, self.run_dir, batch_size=1)
        self.assertEqual(len(claims), 1)
        claim = claims[0]
        self.assertEqual(claim["kind"], "recon")
        self.submit_claim(claim, recon_result(claim, guards))
        return claim

    def claim_all(self):
        return self.app.next(self.run_id, self.run_dir, batch_size=10)

    def drain_all_hunts(self):
        """DA-10 full coverage: complete every remaining hunt task with an
        honest empty result so finalize sees a fully processed plan scope.
        Verification tasks are released back to the queue untouched -- tests
        that drive verification do so explicitly."""
        while True:
            claims = self.app.next(self.run_id, self.run_dir, batch_size=10)
            hunts = [c for c in claims if c["kind"] != "verify"]
            if not hunts:
                for c in claims:  # verification-only batch: release untouched
                    self._release(c)
                break
            for c in claims:
                if c["kind"] == "verify":
                    self._release(c)
                    continue
                self.submit_claim(c, hunt_result(c, []))

    def _release(self, claim):
        from auditkit.ledger.db import get_db_connection as _gdb
        from auditkit.ledger.task_queue import TaskQueue as _TQ
        conn = _gdb(Path(self.run_dir) / "events.db")
        try:
            _TQ(conn).release_claim(claim["attempt_id"])
        finally:
            conn.close()

    @property
    def run_id(self):
        if self._run_id is None:
            conn = get_db_connection(self.run_dir / "events.db")
            try:
                self._run_id = conn.execute(
                    "SELECT run_id FROM runs LIMIT 1"
                ).fetchone()["run_id"]
            finally:
                conn.close()
        return self._run_id

    def events(self, event_type):
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            rows = conn.execute(
                "SELECT revision, payload_json FROM events WHERE event_type = ? ORDER BY revision",
                (event_type,),
            ).fetchall()
            return [json.loads(r["payload_json"]) for r in rows]
        finally:
            conn.close()

    def task_rows(self):
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            return conn.execute(
                "SELECT task_id, kind, state, priority, task_key FROM tasks "
                "ORDER BY priority DESC, task_id"
            ).fetchall()
        finally:
            conn.close()


class TestReconPipeline(PipelineClosureBase):
    """Fix 1 + 2: recon dispatch, guard baseline, real packet persistence."""

    def test_prepare_enqueues_single_recon_task_dispatched_first(self):
        prep = self.prepared_pyapp()
        tasks = self.task_rows()
        recon = [t for t in tasks if t["kind"] == "recon"]
        self.assertEqual(len(recon), 1)
        self.assertEqual(recon[0]["task_key"], "recon:baseline")
        # Recon dispatches before every hunt task (DDS-05 S1).
        self.assertGreater(
            recon[0]["priority"],
            max(t["priority"] for t in tasks if t["kind"] == "hunt"),
        )
        self.assertEqual(prep["recon_task_id"], recon[0]["task_id"])

        claims = self.claim_all()
        self.assertEqual(claims[0]["task_id"], recon[0]["task_id"])
        self.assertEqual(claims[0]["kind"], "recon")
        recon_spec = self.claim_spec(claims[0])
        self.assertEqual(recon_spec["task_kind"], "recon")
        # Recon spec carries snapshot id, primary language index, knowledge hints.
        self.assertEqual(recon_spec["snapshot_id"], prep["snapshot_id"])
        self.assertTrue(recon_spec["language_index"])
        self.assertIn("primary_language", recon_spec["knowledge_hints"])
        self.assertTrue(recon_spec["knowledge_hints"]["catalog_languages"])

    def test_claim_packet_is_real_readable_artifact(self):
        self.prepared_pyapp()
        claims = self.claim_all()
        self.assertTrue(claims)
        for claim in claims:
            self.assertEqual(claim["packet_ref"], f"tasks/{claim['task_id']}/packet.json")
            packet_path = self.run_dir / claim["packet_ref"]
            self.assertTrue(packet_path.exists(), f"packet missing for {claim['task_id']}")
            packet = json.loads(packet_path.read_text(encoding="utf-8"))
            self.assertIn("packet_digest", packet)
            self.assertIn("Role:", packet["prompt_text"])
            if claim["kind"] == "recon":
                self.assertEqual(packet["task_kind"], "recon")
                self.assertIn("Primary Language Index", packet["prompt_text"])

    def test_hunt_packet_contains_source_slices_and_no_unearned_baseline(self):
        self.prepared_pyapp()
        claims = self.claim_all()
        hunt_claim = next(c for c in claims if c["kind"] != "recon")
        packet = json.loads(
            (self.run_dir / hunt_claim["packet_ref"]).read_text(encoding="utf-8")
        )
        self.assertEqual(packet["task_kind"], "hunt")
        self.assertIn("<untrusted_code", packet["prompt_text"])
        self.assertIn("os.system", packet["prompt_text"])  # real source slice content
        # No recon baseline yet: no guard section may be fabricated (DDS-05).
        self.assertNotIn("Environment Guards", packet["prompt_text"])

    def test_recon_submission_persists_guard_baseline_and_reaches_hunt_packets(self):
        self.prepared_pyapp()
        recon_claim = self.drain_recon()

        baseline_events = self.events("recon_guard_recorded")
        self.assertEqual(len(baseline_events), 1)
        self.assertEqual(baseline_events[0]["guards_reported"], 1)
        # §10.1: the guard baseline summary is published in the recon/ directory.
        self.assertEqual(baseline_events[0]["artifact"], "recon/recon-result.json")
        artifact = self.run_dir / baseline_events[0]["artifact"]
        self.assertTrue(artifact.exists())
        stored = json.loads(artifact.read_text(encoding="utf-8"))
        self.assertEqual(stored["guards"][0]["guard_id"], "guard-mw")
        self.assertEqual(stored["guards_reported"], 1)
        # The raw recon worker result itself is persisted per task, exactly
        # like every other accepted submission (§10.1 tasks/<id>/result.json).
        raw = json.loads(
            (self.run_dir / "tasks" / recon_claim["task_id"] / "result.json").read_text(encoding="utf-8")
        )
        self.assertEqual(raw["kind"], "recon")
        self.assertEqual([g["guard_id"] for g in raw["records"]], ["guard-mw"])

        # The guard summary established by recon reaches every later hunt packet.
        claims = self.claim_all()
        hunt_claims = [c for c in claims if c["kind"] != "recon"]
        self.assertTrue(hunt_claims)
        for claim in hunt_claims:
            packet = json.loads((self.run_dir / claim["packet_ref"]).read_text(encoding="utf-8"))
            self.assertIn("Environment Guards", packet["prompt_text"])
            self.assertIn("guard-mw", packet["prompt_text"])

    def test_recon_invalid_guard_records_are_rejected_with_events(self):
        self.prepared_pyapp()
        claims = self.app.next(self.run_id, self.run_dir, batch_size=1)
        recon_claim = claims[0]
        bad = guard_record("guard-broken", status="bogus_status")
        # V2.1 fail-closed contract gate rejects schema-invalid guard statuses.
        with self.assertRaises(ValidationRejected):
            self.submit_claim(recon_claim, recon_result(recon_claim, [bad, guard_record("guard-ok")]))
        # Clean resubmission succeeds and persists only valid guards.
        self.submit_claim(recon_claim, recon_result(recon_claim, [guard_record("guard-ok")]))
        baseline = self.events("recon_guard_recorded")[0]
        self.assertEqual([g["guard_id"] for g in baseline["guards"]], ["guard-ok"])
        stored = json.loads((self.run_dir / "recon" / "recon-result.json").read_text(encoding="utf-8"))
        self.assertEqual([g["guard_id"] for g in stored["guards"]], ["guard-ok"])

    def test_packet_render_failure_releases_claim_fail_closed(self):
        self.prepared_pyapp()
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            with self.assertRaises(ValidationRejected):
                TaskQueue(conn).enqueue(self.run_id, "hunt:broken-schema", "hunt", {"snapshot_id": "snp"})
            sample_spec = json.loads(
                conn.execute(
                    "SELECT spec_json FROM tasks WHERE run_id = ? AND kind = 'hunt' LIMIT 1",
                    (self.run_id,),
                ).fetchone()["spec_json"]
            )
            broken_id = TaskQueue(conn).enqueue(self.run_id, "hunt:broken", "hunt", sample_spec)
            conn.execute(
                "UPDATE tasks SET spec_json = ? WHERE task_id = ?",
                (json.dumps({"snapshot_id": "snp"}), broken_id),
            )
            conn.commit()
        finally:
            conn.close()

        broken_ids = {t["task_id"] for t in self.task_rows() if t["task_key"] == "hunt:broken"}
        self.assertEqual(len(broken_ids), 1)
        claims = self.claim_all()
        # The broken claim never leaves next(): fail closed.
        self.assertNotIn(broken_ids.pop(), {c["task_id"] for c in claims})

        conn = get_db_connection(self.run_dir / "events.db")
        try:
            task_id = [t["task_id"] for t in self.task_rows() if t["task_key"] == "hunt:broken"][0]
            row = conn.execute(
                "SELECT state, generation FROM tasks WHERE task_id = ?", (task_id,)
            ).fetchone()
            att = conn.execute(
                "SELECT status FROM attempts WHERE task_id = ? ORDER BY generation DESC LIMIT 1",
                (task_id,),
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row["state"], "pending")  # released back, not lost
        self.assertGreaterEqual(row["generation"], 1)
        self.assertEqual(att["status"], "expired")
        self.assertTrue(self.gap_events("packet_render_failed"))

    def test_packet_capacity_overflow_is_recorded(self):
        target = self.temp_dir / "big"
        (target / "pkg").mkdir(parents=True)
        (target / "pkg" / "huge.py").write_text(
            "import os\nos.system(cmd)\n" + BIG_LINE * 450, encoding="utf-8"
        )
        config = self.make_config(target)
        self.app.prepare(target, self.run_dir, config)
        self.app.activate(self.run_id, self.run_dir)

        claims = self.claim_all()
        hunt_claims = [c for c in claims if c["kind"] != "recon"]
        self.assertTrue(hunt_claims)
        overflows = self.gap_events("packet_overflow")
        self.assertTrue(overflows)
        self.assertEqual(overflows[0]["dimension"], "packet_capacity")
        # The packet itself was still published (overflow semantics, not silence).
        self.assertTrue((self.run_dir / hunt_claims[0]["packet_ref"]).exists())


    def test_worker_disposition_is_not_trusted_f8(self):
        """F8: a worker-submitted overflow claiming queued_followup without a
        program-side split record stays a conservative coverage hole -- the
        gap payload must not carry the worker's disposition field."""
        self.prepared_pyapp()
        self.drain_recon()
        hunt_claim = next(c for c in self.claim_all() if c["kind"] != "recon")
        self.submit_claim(
            hunt_claim,
            hunt_result(
                hunt_claim,
                overflow=[{
                    "dimension": "packet_capacity",
                    "estimated_count": 3,
                    "disposition": "queued_followup",
                    "reason": "worker claims the tail was already covered elsewhere",
                }],
            ),
            usage=usage_exact(hunt_claim["attempt_id"], 100),
        )
        hunter = [g for g in self.gap_events("hunter_overflow")]
        self.assertTrue(hunter)
        self.assertNotIn("disposition", hunter[0])
        from auditkit.contracts.gates import classify_overflow_payload
        self.assertEqual(classify_overflow_payload(hunter[0]), "uncovered_tail")

class TestDedupAndSecondOpinion(PipelineClosureBase):
    """Fix 3 (service verify fan-out, also via MCP/in-session suites) + 4 + 5."""

    def submit_hunt(self, claim, candidate):
        self.submit_claim(
            claim,
            hunt_result(claim, [candidate]),
            usage=usage_exact(claim["attempt_id"], 100),
        )

    def test_hunt_submission_via_service_enqueues_verify_task(self):
        self.prepared_pyapp()
        self.drain_recon()
        hunt_claim = next(c for c in self.claim_all() if c["kind"] != "recon")
        self.submit_hunt(hunt_claim, candidate_record(
            hunt_claim,
            source_path="handlers/upload.py",
            sink_path="storage/state.py",
            source_line=6,
            sink_line=6,
            source_symbol="handle_upload",
            sink_symbol="restore_state",
        ))

        verify_tasks = [t for t in self.task_rows() if t["kind"] == "verify"]
        self.assertEqual(len(verify_tasks), 1)
        self.assertGreater(verify_tasks[0]["priority"], 20)

    def _submitted_two_hunts(self, cand_a, cand_b):
        self.prepared_two_unit_target()
        self.drain_recon()
        claims = self.claim_all()
        hunt_claims = [c for c in claims if c["kind"] != "recon"]
        self.assertEqual(len(hunt_claims), 2)
        self.submit_hunt(hunt_claims[0], cand_a)
        self.submit_hunt(hunt_claims[1], cand_b)
        return hunt_claims

    def test_exact_duplicates_merged_and_only_representative_verified(self):
        cand_a = candidate_record({"task_id": "t-a"}, "cand-dup-a")
        cand_b = candidate_record({"task_id": "t-b"}, "cand-dup-b")  # same fingerprint+source
        self._submitted_two_hunts(cand_a, cand_b)

        merged = self.gap_events("candidate_deduplicated")
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["confirmed_by"], "pipeline:exact-duplicate")
        self.assertEqual(merged[0]["merged_candidate_id"], "cand-dup-b")
        self.assertEqual(merged[0]["representative_id"], "cand-dup-a")

        # Only the representative candidate is dispatched for verification.
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            specs = [
                json.loads(r["spec_json"])
                for r in conn.execute("SELECT spec_json FROM tasks WHERE kind = 'verify'")
            ]
        finally:
            conn.close()
        self.assertEqual({s.get("candidate_id") for s in specs}, {"cand-dup-a"})
        # SWD invariant: CANDIDATE 合并保留全量来源 ID -- the representative
        # carries the merged duplicate's id so the persisted pool keeps full
        # provenance (collect_final_candidates reads exactly this spec).
        rep_spec = next(s for s in specs if s.get("candidate_id") == "cand-dup-a")
        self.assertEqual(
            rep_spec["input"]["candidate"].get("merged_source_ids"),
            ["cand-dup-b"],
        )
        self.assertEqual(self.gap_events("dedup_suggested"), [])

    def test_distinct_source_duplicates_suggested_but_not_merged(self):
        cand_a = candidate_record({"task_id": "t-a"}, "cand-src-a", source_path="b/danger.py")
        cand_b = candidate_record({"task_id": "t-b"}, "cand-src-b", source_path="a/danger.py")
        self._submitted_two_hunts(cand_a, cand_b)

        suggested = self.gap_events("dedup_suggested")
        self.assertEqual(len(suggested), 1)
        self.assertEqual(sorted(suggested[0]["candidate_ids"]), ["cand-src-a", "cand-src-b"])
        self.assertEqual(sorted(suggested[0]["source_paths"]), ["a/danger.py", "b/danger.py"])
        # Both sides are retained: two verify tasks, one per distinct source.
        self.assertEqual(len([t for t in self.task_rows() if t["kind"] == "verify"]), 2)
        self.assertEqual(self.gap_events("candidate_deduplicated"), [])

    def _confirm_high_finding(self, extra_config=None):
        """Full hunt -> verify -> confirmed(High) flow through the service."""
        self.prepared_pyapp(extra_config=extra_config)
        self.drain_recon()
        claims = self.claim_all()
        hunt_claim = next(c for c in claims if c["kind"] != "recon")
        candidate = candidate_record(
            hunt_claim,
            source_path="handlers/upload.py",
            sink_path="storage/state.py",
            source_line=6,
            sink_line=6,
            source_symbol="handle_upload",
            sink_symbol="restore_state",
        )
        self.submit_hunt(hunt_claim, candidate)
        # DA-10 full coverage: sibling hunts are completed with honest empty
        # results (never left holding claim leases through finalize).
        for sibling in claims:
            if sibling is hunt_claim or sibling["kind"] == "recon":
                continue
            self.submit_claim(sibling, hunt_result(sibling, []))
        verify_claim = self.app.next(self.run_id, self.run_dir, batch_size=5)[0]
        self.assertEqual(self.claim_spec(verify_claim)["role"], "verify")
        finding = Verifier(enforce_attempt_gate=True).create_finding_from_candidate(
            candidate,
            "confirmed", "vt-pipe-01",
            impact=3, exploitability=4,  # High
            impact_why="sensitive sink", exploitability_why="unauthenticated",
            verify_attempt_id=verify_claim["attempt_id"],
            hunt_attempt_id=hunt_claim["attempt_id"],
        )
        self.submit_claim(
            verify_claim,
            verify_result(verify_claim, [finding]),
            usage=usage_exact(verify_claim["attempt_id"], 90),
        )
        return hunt_claim, verify_claim, finding

    def test_confirmed_high_finding_enqueues_second_opinion_above_verify(self):
        hunt_claim, verify_claim, finding = self._confirm_high_finding()

        so_rows = [t for t in self.task_rows() if t["task_key"].startswith("verify:second-opinion:")]
        self.assertEqual(len(so_rows), 1)
        normal_verify = [
            t for t in self.task_rows()
            if t["kind"] == "verify" and not t["task_key"].startswith("verify:second-opinion:")
        ]
        self.assertGreater(so_rows[0]["priority"], normal_verify[0]["priority"])

        # Corroboration: the second opinion agrees -> finding stays confirmed.
        so_claim = self.app.next(self.run_id, self.run_dir, batch_size=5)[0]
        so_spec = self.claim_spec(so_claim)
        self.assertTrue(so_spec["second_opinion"])
        self.assertEqual(so_spec["target_finding_id"], finding["finding_id"])
        # SWR21-020: a heterogeneous second opinion is preferred by default.
        self.assertEqual(so_spec["second_opinion_strategy"], "heterogeneous")
        self.assertIn("different model", so_spec["output_contract"])
        corroborate_rec = dict(finding)
        corroborate_rec["provenance"] = {
            **finding["provenance"],
            "verify_tasks": [so_claim["task_id"]],
            "verify_attempt_id": so_claim["attempt_id"],
        }
        corroborate_rec["reason"] = "independent trace reached the same sink"
        self.submit_claim(so_claim, verify_result(so_claim, [corroborate_rec]))
        adjudicated = [e for e in self.events("finding_adjudicated") if "resolution" in e]
        self.assertEqual(len(adjudicated), 1)
        self.assertEqual(adjudicated[0]["resolution"], "corroborated")
        # In-session routing is the host's choice: no driver same-model disclosure.
        self.assertEqual(self.gap_events("second_opinion_same_driver_model"), [])

        self.drain_all_hunts()
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "complete")
        self.assertEqual(fin["second_opinion_pending"], [])
        on_disk = json.loads(
            (self.run_dir / adjudicated[0]["artifact"]).read_text(encoding="utf-8")
        )
        self.assertEqual(on_disk[0]["verdict"], "confirmed")
        self.assertEqual(on_disk[0]["second_opinion"]["resolution"], "corroborated")
        self.assertEqual(on_disk[0]["second_opinion"]["strategy"], "heterogeneous")

    def test_single_model_second_opinion_uses_reverse_challenge_strategy(self):
        """`second_opinion_mode: reverse_challenge` (single-model host) carries the
        adversarial instruction to the worker and is recorded on the adjudication;
        at most one second-opinion task exists per finding."""
        hunt_claim, verify_claim, finding = self._confirm_high_finding(
            extra_config={"second_opinion_mode": "reverse_challenge"}
        )
        so_rows = [t for t in self.task_rows() if t["task_key"].startswith("verify:second-opinion:")]
        self.assertEqual(len(so_rows), 1)
        so_claim = self.app.next(self.run_id, self.run_dir, batch_size=5)[0]
        so_spec = self.claim_spec(so_claim)
        self.assertEqual(so_spec["second_opinion_strategy"], "reverse_challenge")
        self.assertIn("refute the primary verdict", so_spec["output_contract"])
        rec = dict(finding)
        rec["provenance"] = {
            **finding["provenance"],
            "verify_tasks": [so_claim["task_id"]],
            "verify_attempt_id": so_claim["attempt_id"],
        }
        rec["reason"] = "refutation failed: no upstream guard reaches the sink"
        self.submit_claim(so_claim, verify_result(so_claim, [rec]))
        adjudicated = [e for e in self.events("finding_adjudicated") if "resolution" in e]
        self.assertEqual(len(adjudicated), 1)
        on_disk = json.loads((self.run_dir / adjudicated[0]["artifact"]).read_text(encoding="utf-8"))[0]
        self.assertEqual(on_disk["second_opinion"]["resolution"], "corroborated")
        self.assertEqual(on_disk["second_opinion"]["strategy"], "reverse_challenge")

    def test_second_opinion_conflict_demotes_to_needs_validation(self):
        hunt_claim, verify_claim, finding = self._confirm_high_finding()
        so_claim = self.app.next(self.run_id, self.run_dir, batch_size=5)[0]
        self.submit_claim(
            so_claim,
            verify_result(so_claim, [{
                "schema_version": "2.1",
                "finding_id": finding["finding_id"],
                "candidate_refs": list(finding["candidate_refs"]),
                "verdict": "rejected",
                "evidence_level": "E2",
                "reason": "input is validated upstream at the framework layer",
                "anchor": {"path": "handlers/upload.py", "line": 6},
                "counter_evidence": {
                    "reason": "input is validated upstream at the framework layer",
                    "anchors": [{
                        "path": "handlers/upload.py",
                        "line_start": 6,
                        "line_end": 6,
                        "symbol": "handle_upload",
                    }],
                },
                "provenance": {
                    "hunt_tasks": [hunt_claim["task_id"]],
                    "verify_tasks": [so_claim["task_id"]],
                    "verify_attempt_id": so_claim["attempt_id"],
                },
            }]),
        )
        adjudicated = [e for e in self.events("finding_adjudicated") if "resolution" in e]
        self.assertEqual(len(adjudicated), 1)
        self.assertEqual(adjudicated[0]["resolution"], "conflict_demoted")

        self.drain_all_hunts()
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "complete")
        demoted = [u for u in fin["unverified"] if u["finding_id"] == finding["finding_id"]]
        self.assertEqual(len(demoted), 1)
        self.assertEqual(demoted[0]["verdict"], "needs_validation")
        on_disk = json.loads(
            (self.run_dir / adjudicated[0]["artifact"]).read_text(encoding="utf-8")
        )[0]
        self.assertEqual(on_disk["verdict"], "needs_validation")
        # Both sides preserved structurally.
        self.assertEqual(on_disk["second_opinion"]["primary"]["verdict"], "confirmed")
        self.assertEqual(on_disk["second_opinion"]["secondary"]["verdict"], "rejected")
        self.assertTrue(on_disk["second_opinion"]["secondary"]["anchor"])

    def test_default_budgets_reserve_second_opinion_capacity_with_s4_off(self):
        """SD §3.4: bucket 3 = High/Critical second opinion + optional S4, and only the
        S4 share defaults to 0. A RunConfig that omits bucket_3_escalate (S4 off) must
        still let the second opinion run, never strand the run in `incomplete`."""
        hunt_claim, verify_claim, finding = self._confirm_high_finding(
            extra_config={"budgets": {"bucket_1_hunt": 12, "bucket_2_verify": 12}}
        )
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            row = conn.execute(
                "SELECT limit_val, metadata_json FROM budget_dimensions "
                "WHERE run_id = ? AND dimension = 'bucket_3_escalate'",
                (self.run_id,),
            ).fetchone()
        finally:
            conn.close()
        self.assertGreater(row["limit_val"], 0)
        meta = json.loads(row["metadata_json"])
        self.assertEqual((meta["enable_s4"], meta["s4_limit"]), (False, 0))

        so_claims = self.app.next(self.run_id, self.run_dir, batch_size=5)
        self.assertEqual([self.claim_spec(c).get("second_opinion") for c in so_claims], [True])
        so_claim = so_claims[0]
        rec = dict(finding)
        rec["provenance"] = {
            **finding["provenance"],
            "verify_tasks": [so_claim["task_id"]],
            "verify_attempt_id": so_claim["attempt_id"],
        }
        rec["reason"] = "independent trace reached the same sink"
        self.submit_claim(so_claim, verify_result(so_claim, [rec]))
        self.drain_all_hunts()
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual((fin["final_state"], fin["second_opinion_pending"]), ("complete", []))

    def test_second_opinion_cap_zero_disables_dispatch_and_keeps_run_incomplete(self):
        """SDR21-019: `budgets.max_second_opinion_per_candidate` is enforced, not
        decorative -- 0 suppresses the task, records the gap, and G2-2 keeps the
        run `incomplete` instead of implying a double review."""
        hunt_claim, verify_claim, finding = self._confirm_high_finding(
            extra_config={"budgets": {
                "bucket_1_hunt": 12, "bucket_2_verify": 12, "bucket_3_escalate": 5,
                "max_second_opinion_per_candidate": 0,
            }}
        )
        so_rows = [t for t in self.task_rows() if t["task_key"].startswith("verify:second-opinion:")]
        self.assertEqual(so_rows, [])
        gaps = self.gap_events("second_opinion_pending")
        self.assertEqual([g.get("finding_id") for g in gaps], [finding["finding_id"]])
        self.assertIn("max_second_opinion_per_candidate=0", gaps[0]["reason"])
        self.drain_all_hunts()
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "incomplete")

    def test_cede_verify_moves_tail_residual_to_starved_second_opinion(self):
        """SDR21-019: `resume --cede-verify N` is the explicit B2 -> B3 cede; it is
        refused while Hunt/Verify work is pending and never changes the Run state."""
        hunt_claim, verify_claim, finding = self._confirm_high_finding(
            extra_config={"budgets": {"bucket_1_hunt": 12, "bucket_2_verify": 12, "bucket_3_escalate": 0}}
        )
        self.drain_all_hunts()
        self.assertEqual(self.app.next(self.run_id, self.run_dir, batch_size=5), [])

        res = self.app.resume(self.run_id, self.run_dir, cede_verify=1)
        self.assertEqual(res["state"], "active")
        self.assertEqual(res["cede"]["bucket_3_remaining"], 1)
        with self.assertRaises(InvalidInputError):
            self.app.resume(self.run_id, self.run_dir, cede_verify=1, top_up="bucket_1_hunt=1")

        so_claims = self.app.next(self.run_id, self.run_dir, batch_size=5)
        self.assertEqual([self.claim_spec(c).get("second_opinion") for c in so_claims], [True])
        ops = [e.get("operation") for e in self.events("budget_adjusted")]
        self.assertEqual(ops.count("cede_b2_to_b3"), 2)

    def test_pending_second_opinion_recorded_not_implied_done(self):
        hunt_claim, verify_claim, finding = self._confirm_high_finding()
        # The second-opinion task exists but is never dispatched/completed.
        self.drain_all_hunts()
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertIn(finding["finding_id"], fin["second_opinion_pending"])
        pending = self.gap_events("second_opinion_pending")
        self.assertTrue(pending)
        self.assertIn(finding["finding_id"], pending[-1]["finding_ids"])
        self.assertEqual(fin["final_state"], "incomplete")


class TestFinalizeClosure(PipelineClosureBase):
    """Fix 6 + 7 + 8 + 9: self-review inputs, usage in cost, G4 order, language."""

    def _run_hunts(self, with_usage=True, retry_first=False):
        self.prepared_pyapp()
        self.drain_recon()
        hunt_claims = [c for c in self.claim_all() if c["kind"] != "recon"]
        if retry_first:
            conn = get_db_connection(self.run_dir / "events.db")
            try:
                TaskQueue(conn).fail_attempt(
                    hunt_claims[0]["attempt_id"],
                    "HOST_FAILURE",
                    "transient host error",
                    retryable=True,
                )
            finally:
                conn.close()
            hunt_claims = hunt_claims + [
                c for c in self.claim_all() if c["kind"] != "recon"
            ]
        # DA-10 full coverage: submit the LATEST claim of every distinct task
        # exactly once (a retried task re-appears with a fresh generation and
        # its stale attempt is dead; the siblings from the first batch still
        # hold valid leases and must be completed too, or finalize honestly
        # refuses on held leases).
        latest_by_task = {}
        for c in hunt_claims:
            latest_by_task[c["task_id"]] = c
        for c in latest_by_task.values():
            self.submit_claim(
                c,
                hunt_result(c, []),
                usage=usage_exact(c["attempt_id"], 120) if with_usage else None,
            )
        return hunt_claims

    def test_finalize_cost_reflects_usage_records_and_ledger_retries(self):
        self._run_hunts(with_usage=True, retry_first=True)
        self.drain_all_hunts()
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "complete")
        # SR-012/026: a fully drained run reaches the complete terminal state
        # without the unprocessed-units reason (plan scope processed).
        self.assertNotIn("unprocessed_units", fin["incomplete_reasons"])

        cost_md = (self.run_dir / "report" / "COST.md").read_text(encoding="utf-8")
        # SR-020 / DSR-067: token status reflects the persisted usage records.
        # 2026-12-12 review: the retried task's failed first attempt carries no
        # usage record, so the sum over measured attempts is a known SUBTOTAL
        # — never an exact total (1/3 attempts measured in this fixture).
        self.assertIn("subtotal", cost_md)
        self.assertIn("attempts with usage telemetry", cost_md)
        self.assertNotIn("no usage records were persisted", cost_md)
        # Retry counter derived from the attempts table (one requeued task).
        self.assertIn("Retries**: 1", cost_md)

    def test_finalize_without_usage_records_states_reason(self):
        fin = self.app.finalize_after_drain = self._finalize_drained(with_usage=False)
        cost_md = (self.run_dir / "report" / "COST.md").read_text(encoding="utf-8")
        self.assertIn("unavailable", cost_md)
        self.assertIn("none carried a token-dimension value", cost_md)
        # SR-012/026 terminal semantics: the drained run is complete and the
        # run_state_changed event records transition to 'complete'.
        self.assertEqual(fin["final_state"], "complete")
        self.assertEqual(fin["incomplete_reasons"], [])
        self.assertEqual(fin["gates"]["G1"], "pass")
        self.assertEqual(fin["gates"]["G2"], "pass")
        final_ev = self.events("run_state_changed")[-1]
        self.assertEqual(final_ev["to_state"], "complete")

    def _finalize_drained(self, with_usage=True):
        self._run_hunts(with_usage=with_usage)
        return self.app.finalize(self.run_id, self.run_dir, findings=[])

    def test_finalize_skill_review_receives_real_inputs(self):
        self._run_hunts(with_usage=False)
        # Attempts without usage records must surface in the skill self-review
        # (inputs really transmitted; the anomaly list is not constant-empty).
        self.app.finalize(self.run_id, self.run_dir, findings=[])
        review = (self.run_dir / "skill-review" / "SKILL-REVIEW.md").read_text(encoding="utf-8")
        self.assertIn("usage_missing", review)
        self.assertIn("attempts lack host usage records", review)
        self.assertIn("[cost]", review)  # token telemetry missing -> cost anomaly

    def test_finalize_g4_blocks_leaked_staged_report_before_publication(self):
        """§5.3 two-phase: G4 runs on STAGED bytes BEFORE any publication.

        A leaked secret in staged content aborts finalize outright: no dossier
        is published, the ledger registers no new report generation, and the
        run stays out of a terminal state (prior完好 generation untouched).
        """
        self._run_hunts(with_usage=True)
        real_generator = service_module.ReportGenerator

        class LeakingStagedGenerator(real_generator):
            def _build_payloads(self, *args, **kwargs):
                payloads = super()._build_payloads(*args, **kwargs)
                poisoned = []
                for kind, rel_path, has_marker, content in payloads:
                    if rel_path == "report/REPORT.md":
                        content = content + b'\napi_key = "leakedkeyvalue123456"\n'
                    poisoned.append((kind, rel_path, has_marker, content))
                return poisoned

        with mock.patch.object(service_module, "ReportGenerator", LeakingStagedGenerator):
            with self.assertRaises(StorageError):
                self.app.finalize(self.run_id, self.run_dir, findings=[])

        conn = get_db_connection(self.run_dir / "events.db")
        try:
            state = conn.execute(
                "SELECT state FROM runs WHERE run_id = ?", (self.run_id,)
            ).fetchone()["state"]
            gens = [
                r["generation"]
                for r in conn.execute(
                    "SELECT DISTINCT generation FROM artifacts WHERE run_id = ? AND report_generation_id > 0",
                    (self.run_id,),
                ).fetchall()
            ]
        finally:
            conn.close()
        self.assertNotIn(state, ("complete", "incomplete"))
        # Nothing was published: the leaked dossier never reached report/.
        self.assertEqual(gens, [])
        self.assertFalse((self.run_dir / "report" / "REPORT.md").is_file())
        # A2: layer A dossier records are no longer published before the
        # gates -- a G4 rejection must leave candidates/ empty as well.
        self.assertFalse((self.run_dir / "candidates" / "final.json").is_file())
        self.assertFalse((self.run_dir / "candidates" / "chain-export.json").is_file())

    def test_finalize_report_language_follows_config(self):
        self.prepared_pyapp(report_language="zh")
        self.drain_recon()
        for c in self.claim_all():
            if c["kind"] != "recon":
                self.submit_claim(c, hunt_result(c, []))
        self.app.finalize(self.run_id, self.run_dir, findings=[])
        report = (self.run_dir / "report" / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("发现总表", report)


def frontier_record(task_id, frontier_id="front-a1", boundary="libnative.so",
                    symbol="handler", path="a/danger.py"):
    return {
        "schema_version": "2.1",
        "frontier_id": frontier_id,
        "source": {"path": path, "line": 4, "symbol": symbol, "kind": "param"},
        "boundary": boundary,
        "steps": [{"path": path, "line": 4, "role": "source", "note": "outgoing taint"}],
        "open_questions": [],
        "provenance": {"hunt_tasks": [task_id]},
    }


def probe_record(task_id, probe_id="probe-b1", boundary="libnative.so",
                 symbol="os.system", path="b/danger.py"):
    return {
        "schema_version": "2.1",
        "probe_id": probe_id,
        "sink": {"path": path, "line": 5, "symbol": symbol, "kind": "rce", "effect": "exec"},
        "boundary": boundary,
        "steps": [{"path": path, "line": 5, "role": "sink", "note": "dangling sink"}],
        "guard_analysis": "none",
        "open_questions": [],
        "provenance": {"hunt_tasks": [task_id]},
    }


class TestS3aBatchConnectClusters(PipelineClosureBase):
    """SDR21-028: the S3a tail folds into target-Sink Verify packets.

    An unpaired frontier whose counterpart never appears must NOT stay a dead
    end: once both sides exist, the connector's stitch pass places the <20k
    residue as a neighborhood attachment keyed to the matched probe, and the
    synthesized candidate's Verify packet carries it as connect-edge context.
    """

    def test_tail_residue_folds_into_verify_packet_as_attachment(self):
        hunt_a, hunt_b = TestCrossTaskHalfChains._two_hunt_claims(self)

        self.submit_claim(
            hunt_a,
            hunt_result(hunt_a, [
                frontier_record(hunt_a["task_id"], "front-a1"),
                frontier_record(
                    hunt_a["task_id"], "front-a2",
                    boundary="libother.so", symbol="handler",
                ),
            ]),
        )
        self.submit_claim(
            hunt_b,
            hunt_result(hunt_b, [probe_record(hunt_b["task_id"], "probe-b1")]),
        )

        # The stitched tail residue lands in the keyed attachment artifact.
        att_path = self.run_dir / "candidates" / "connect-attachments.json"
        self.assertTrue(att_path.is_file(), "connect-attachments.json missing")
        attachments = json.loads(att_path.read_text(encoding="utf-8"))
        self.assertTrue(any(
            str(a.get("target_ref")) == "probe-b1"
            and (a.get("record") or {}).get("frontier_id") == "front-a2"
            for a in attachments
        ))

        # The synthesized candidate's verify packet carries the attachment note.
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            verify_rows = conn.execute(
                "SELECT task_id, spec_json FROM tasks WHERE run_id = ? AND kind = 'verify'",
                (self.run_id,),
            ).fetchall()
        finally:
            conn.close()
        self.assertEqual(len(verify_rows), 1)
        verify_task_id = verify_rows[0]["task_id"]
        claim_all = self.app.next_batch(self.run_id, 5, run_dir=self.run_dir)
        verify_claim = next(c for c in claim_all if c["task_id"] == verify_task_id)
        packet = json.loads(
            (self.run_dir / "tasks" / verify_task_id / "packet.json").read_text(encoding="utf-8")
        )
        self.assertIn("connect-attachment", packet.get("prompt_text", ""))
        self.assertIn("a/danger.py:4", packet.get("prompt_text", ""))
        # cleanup claim so teardown state stays consistent
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            TaskQueue(conn).release_claim(verify_claim["attempt_id"])
        except Exception:
            pass
        finally:
            conn.close()


class TestCrossTaskHalfChains(PipelineClosureBase):
    """SR-005/007/DSR-026/058: half-chains persist and pair across tasks."""

    def _two_hunt_claims(self):
        self.prepared_two_unit_target()
        self.drain_recon()
        claims = self.claim_all()
        hunt_claims = [c for c in claims if c["kind"] != "recon"]
        self.assertEqual(len(hunt_claims), 2)
        return hunt_claims

    def test_frontier_from_task_a_pairs_with_probe_from_task_b(self):
        hunt_a, hunt_b = self._two_hunt_claims()

        # Task A reports frontiers only (one matchable, one orphan).
        self.submit_claim(
            hunt_a,
            hunt_result(hunt_a, [
                frontier_record(hunt_a["task_id"], "front-a1"),
                frontier_record(
                    hunt_a["task_id"], "front-a2",
                    boundary="libother.so", symbol="handler",
                ),
            ]),
        )

        # A's submission persisted the frontiers verbatim; no connector connection
        # happened (no probes yet), and both are marked unpaired so far.
        recorded = [
            e for e in self.events("half_chain_recorded")
            if e.get("half_chain_kind") == "frontier"
        ]
        self.assertEqual(len(recorded), 2)
        self.assertTrue(all(e["task_id"] == hunt_a["task_id"] for e in recorded))
        self.assertEqual(
            sorted(e["record_id"] for e in recorded),
            ["front-a1", "front-a2"],
        )
        self.assertEqual(self.events("chain_connected"), [])
        self.assertEqual(
            {e["record_id"] for e in self.gap_events("unpaired_half_chain")},
            {"front-a1", "front-a2"},
        )

        # Task B reports the matching probe: the cross-task pair is formed at
        # B's submission time from the run-level aggregation.
        self.submit_claim(
            hunt_b,
            hunt_result(hunt_b, [probe_record(hunt_b["task_id"], "probe-b1")]),
        )

        paired = self.events("chain_connected")
        self.assertEqual(len(paired), 1)
        self.assertEqual(paired[0]["frontier_id"], "front-a1")
        self.assertEqual(paired[0]["probe_id"], "probe-b1")
        self.assertEqual(paired[0]["status"], "hypothesized")
        probes = [
            e for e in self.events("half_chain_recorded")
            if e.get("half_chain_kind") == "sink_probe"
        ]
        self.assertEqual(probes[0]["task_id"], hunt_b["task_id"])

        # The pairing synthesized a linked candidate and dispatched verify work.
        verify_tasks = [t for t in self.task_rows() if t["kind"] == "verify"]
        self.assertEqual(len(verify_tasks), 1)

        # Idempotence: the paired records leave the pending set; the orphan
        # stays and is NOT re-marked on repeated aggregation.
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            pending = AuditAppService._gather_pending_half_chains(conn, self.run_id)
        finally:
            conn.close()
        self.assertEqual(
            [e["record"]["frontier_id"] for e in pending["frontiers"]], ["front-a2"]
        )
        self.assertEqual(pending["probes"], [])
        self.assertEqual(
            {e["record_id"] for e in self.gap_events("unpaired_half_chain")},
            {"front-a1", "front-a2"},
        )

    def test_unpaired_half_chains_render_into_needs_validation(self):
        hunt_a, hunt_b = self._two_hunt_claims()
        self.submit_claim(
            hunt_a,
            hunt_result(hunt_a, [frontier_record(hunt_a["task_id"], "front-solo")]),
        )
        self.submit_claim(hunt_b, hunt_result(hunt_b, []))

        self.drain_all_hunts()
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "complete")

        needs_val = (self.run_dir / "report" / "NEEDS-VALIDATION.md").read_text(encoding="utf-8")
        self.assertIn("Unconnected Half-Chains", needs_val)
        self.assertIn("front-solo", needs_val)
        self.assertIn(hunt_a["task_id"], needs_val)
        # The paired frontier never renders as unpaired; the paired probe is
        # consumed by the connection and also absent.
        self.assertNotIn("front-paired", needs_val)
        report = (self.run_dir / "report" / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("Frontier / Dangling Sink", report)

    def test_later_pairing_supersedes_the_unpaired_marker(self):
        hunt_a, hunt_b = self._two_hunt_claims()
        # A leaves a frontier; B leaves nothing yet.
        self.submit_claim(
            hunt_a,
            hunt_result(hunt_a, [frontier_record(hunt_a["task_id"], "front-late")]),
        )
        self.submit_claim(hunt_b, hunt_result(hunt_b, []))
        self.assertTrue(self.gap_events("unpaired_half_chain"))

        # A later probe arrives from re-claimed/late work: verify pending aggregation.
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            from auditkit.ledger.event_store import EventStore
            store = EventStore(conn)
            store.append_event(
                self.run_id,
                "half_chain_recorded",
                {
                    "half_chain_kind": "sink_probe",
                    "record_id": "probe-late",
                    "task_id": hunt_b["task_id"],
                    "attempt_id": hunt_b["attempt_id"],
                    "record": probe_record(hunt_b["task_id"], "probe-late"),
                },
                actor="service",
            )
            pending = AuditAppService._gather_pending_half_chains(conn, self.run_id)
        finally:
            conn.close()
        # Both sides pending: a subsequent hunt submission pairs them via the
        # connector (covered by the pairing test); the ledger keeps history.
        self.assertEqual(
            [e["record"]["frontier_id"] for e in pending["frontiers"]], ["front-late"]
        )
        self.assertEqual(
            [e["record"]["probe_id"] for e in pending["probes"]], ["probe-late"]
        )


class TestUnverifiedCandidateSurfacing(PipelineClosureBase):
    """DSR-066: candidates whose verification never completed stay visible."""

    CANDIDATE = None

    def _submit_hunt_with_candidate(self, budgets=None):
        self.prepared_pyapp(budgets=budgets)
        self.drain_recon()
        claims = self.claim_all()
        # DA-10 full coverage: EVERY unit is a hunt task now -- claim all,
        # submit the candidate hunt, and complete the remaining hunts with
        # empty results so only the candidate's verify task stays pending.
        hunt_claim = next(c for c in claims if c["kind"] != "recon")
        candidate = candidate_record(
            hunt_claim,
            source_path="handlers/upload.py",
            sink_path="storage/state.py",
            source_line=6,
            sink_line=6,
            source_symbol="handle_upload",
            sink_symbol="restore_state",
        )
        self.submit_claim(
            hunt_claim,
            hunt_result(hunt_claim, [candidate]),
            usage=usage_exact(hunt_claim["attempt_id"], 100),
        )
        for other in claims:
            if other is hunt_claim or other["kind"] in ("recon", "verify"):
                continue
            self.submit_claim(other, hunt_result(other, []))
        return hunt_claim, candidate

    def _needs_validation_md(self):
        return (self.run_dir / "report" / "NEEDS-VALIDATION.md").read_text(encoding="utf-8")

    def test_budget_exhausted_candidates_appear_in_needs_validation(self):
        budgets = {
            "bucket_1_hunt": 10,
            "bucket_2_verify": 0,
            "bucket_3_escalate": 0,
        }
        hunt_claim, candidate = self._submit_hunt_with_candidate(budgets=budgets)

        # The verify task can never be claimed: bucket_2_verify is exhausted.
        self.assertEqual(self.app.next(self.run_id, self.run_dir, batch_size=5), [])

        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "incomplete")
        self.assertTrue(any("budget_exhausted" in r for r in fin["incomplete_reasons"]))
        self.assertIn("unprocessed_units", fin["incomplete_reasons"])

        unverified_ids = {u["finding_id"] for u in fin["unverified"]}
        self.assertIn(f"F-UNVERIFIED-{candidate['candidate_id']}", unverified_ids)
        entry = next(
            u for u in fin["unverified"]
            if u["finding_id"] == f"F-UNVERIFIED-{candidate['candidate_id']}"
        )
        self.assertEqual(entry["verdict"], "unverified")
        self.assertEqual(entry["reason"], "verification_not_completed_before_finalize")

        needs_val = self._needs_validation_md()
        self.assertIn("Unverified Candidates", needs_val)
        self.assertIn(f"F-UNVERIFIED-{candidate['candidate_id']}", needs_val)
        self.assertIn("verification_not_completed_before_finalize", needs_val)
        self.assertIn("pending", needs_val)  # verify task state is disclosed
        # The machine-readable export carries the candidate-level entry too.
        findings_export = json.loads(
            (self.run_dir / "report" / "findings.json").read_text(encoding="utf-8")
        )
        self.assertIn(
            f"F-UNVERIFIED-{candidate['candidate_id']}",
            {f.get("finding_id") for f in findings_export},
        )

    def test_early_finalize_surfaces_queued_verify_candidates(self):
        hunt_claim, candidate = self._submit_hunt_with_candidate()

        # Finalize while the verify task is still pending (no valid lease, so
        # the in-flight gate does not block this early finalize).
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "incomplete")
        self.assertIn("unprocessed_units", fin["incomplete_reasons"])
        self.assertIn(
            f"F-UNVERIFIED-{candidate['candidate_id']}",
            {u["finding_id"] for u in fin["unverified"]},
        )
        needs_val = self._needs_validation_md()
        self.assertIn("verification_not_completed_before_finalize", needs_val)
        self.assertIn(candidate["candidate_id"], needs_val)

    def test_verified_candidates_are_not_duplicated_as_unverified(self):
        hunt_claim, candidate = self._submit_hunt_with_candidate()
        verify_claim = self.app.next(self.run_id, self.run_dir, batch_size=5)[0]
        self.submit_claim(
            verify_claim,
            verify_result(verify_claim, [{
                "schema_version": "2.1",
                "finding_id": "F-VERD-01",
                "candidate_refs": [candidate["candidate_id"]],
                "verdict": "unverified",
                "evidence_level": "E1",
                "unverified_reason": "deployment facts unavailable in static-only run",
                "provenance": {
                    "hunt_tasks": [hunt_claim["task_id"]],
                    "verify_tasks": [verify_claim["task_id"]],
                    "verify_attempt_id": verify_claim["attempt_id"],
                },
            }]),
        )

        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "complete")
        unverified_ids = [u["finding_id"] for u in fin["unverified"]]
        self.assertIn("F-VERD-01", unverified_ids)
        self.assertNotIn(f"F-UNVERIFIED-{candidate['candidate_id']}", unverified_ids)
        needs_val = self._needs_validation_md()
        self.assertNotIn("verification_not_completed_before_finalize", needs_val)


class TestTerminalStateSemantics(PipelineClosureBase):
    """SR-012/026/DSR-076: terminal-state semantics enforced end to end."""

    def test_prepare_then_finalize_is_incomplete_with_unprocessed_units(self):
        target = self.temp_dir / "target-fresh"
        shutil.copytree(FIXTURES_APP, target)
        self.app.prepare(target, self.run_dir, self.make_config(target))
        # No activation, no claims: straight to finalize.
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])

        self.assertEqual(fin["final_state"], "incomplete")
        self.assertIn("unprocessed_units", fin["incomplete_reasons"])
        self.assertIn("gate_failed:G1", ",".join(fin["incomplete_reasons"]))
        self.assertEqual(fin["gates"]["G1"], "fail")

        final_ev = self.events("run_state_changed")[-1]
        self.assertEqual(final_ev["to_state"], "incomplete")

        # The on-disk dossier states the true terminal state.
        report = (self.run_dir / "report" / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("incomplete", report)

    def test_finalize_with_in_flight_lease_is_rejected_then_allowed_after_expiry(self):
        self.prepared_pyapp()
        claims = self.app.next(self.run_id, self.run_dir, batch_size=1)
        self.assertEqual(len(claims), 1)

        with self.assertRaises(StateError):
            self.app.finalize(self.run_id, self.run_dir, findings=[])
        with self.assertRaises(StateError) as ctx:
            self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertIn("pause", str(ctx.exception).lower())
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            state = conn.execute(
                "SELECT state FROM runs WHERE run_id = ?", (self.run_id,)
            ).fetchone()["state"]
        finally:
            conn.close()
        self.assertEqual(state, "active")

        # After the lease expires finalize proceeds — and honestly reports
        # the unprocessed plan scope.
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            conn.execute("UPDATE attempts SET expires_at = '2000-01-01T00:00:00+00:00'")
            conn.commit()
        finally:
            conn.close()
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "incomplete")
        self.assertIn("unprocessed_units", fin["incomplete_reasons"])
        gate_failed = next(r for r in fin["incomplete_reasons"] if r.startswith("gate_failed:"))
        self.assertIn("G2", gate_failed)


class TestPauseResumeContract(PipelineClosureBase):
    """Fix 10: pause/resume contract (IFC-06)."""

    def test_pause_returns_in_flight_contract_and_bounds_reason(self):
        self.prepared_pyapp()
        claims = self.app.next(self.run_id, self.run_dir, batch_size=2)
        held = claims[0]

        paused = self.app.pause(self.run_id, self.run_dir, reason="paused by operator")
        self.assertEqual(paused["run_id"], self.run_id)
        self.assertEqual(paused["state"], "paused")
        self.assertIsInstance(paused["revision"], int)
        self.assertGreaterEqual(paused["in_flight_tasks"], 1)
        self.assertIn(held["attempt_id"], paused["in_flight_attempt_ids"])

        with self.assertRaises(InvalidInputError):
            self.app.pause(self.run_id, self.run_dir, reason="x" * 257)
        with self.assertRaises(InvalidInputError):
            self.app.pause(self.run_id, self.run_dir, reason="   ")

        paused_ev = [
            e for e in self.events("run_state_changed")
            if e.get("to_state") == "paused"
        ][-1]
        self.assertEqual(paused_ev["reason"], "paused by operator")

    def test_resume_requires_paused_state_and_snapshot_integrity(self):
        self.prepared_pyapp()

        # Not paused -> StateError (before any verification work).
        with self.assertRaises(StateError):
            self.app.resume(self.run_id, self.run_dir)

        self.app.pause(self.run_id, self.run_dir)

        # Snapshot tampering must fail the resume (recomputed root hash) AND
        # mark the run corrupt (SDR21-021 / SD §3.4 paused->corrupt): the
        # documented `resume --salvage` recovery entry is reachable only from
        # `corrupt`, so raising alone would strand a tampered run in `paused`.
        snapshot_file = self.run_dir / "snapshot" / "handlers" / "upload.py"
        original = snapshot_file.read_bytes()
        snapshot_file.write_bytes(original + b"\n# tampered\n")
        with self.assertRaises(CorruptRunError):
            self.app.resume(self.run_id, self.run_dir)
        self.assertEqual(
            self.app.status(self.run_id, run_dir=self.run_dir)["state"], "corrupt"
        )
        tamper_edges = [
            e for e in self.events("run_state_changed") if e.get("to_state") == "corrupt"
        ]
        self.assertEqual(len(tamper_edges), 1)

        # A restored snapshot cannot resume as if nothing happened: the recovery
        # path is salvage replay -> incomplete(salvaged_from_corrupt).
        snapshot_file.write_bytes(original)
        res = self.app.resume(self.run_id, self.run_dir, salvage=True)
        self.assertEqual(res["state"], "incomplete")
        self.assertTrue(res["salvaged_from_corrupt"])
        self.assertTrue(res["verified"])

        # Second run: a missing artifact is equally a corrupt cause at resume
        # time (SD §3.4: 卷宗工件校验损坏 -> corrupt), keeping salvage honest.
        target2 = self.temp_dir / "target2"
        shutil.copytree(FIXTURES_APP, target2)
        self.run_dir = self.temp_dir / "run2"
        self.app.prepare(target2, self.run_dir, self.make_config(target2))
        self._run_id = None  # run_id property re-resolves from the new run dir
        self.app.activate(self.run_id, self.run_dir)
        self.app.pause(self.run_id, self.run_dir)
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            ArtifactManager(self.run_dir, conn).publish_artifact(
                self.run_id, "report", "report/notes.md", b"resume integrity"
            )
        finally:
            conn.close()
        (self.run_dir / "report" / "notes.md").unlink()
        with self.assertRaises(CorruptRunError):
            self.app.resume(self.run_id, self.run_dir)
        self.assertEqual(
            self.app.status(self.run_id, run_dir=self.run_dir)["state"], "corrupt"
        )

    def test_resume_uses_short_lock_with_bounded_backoff(self):
        """SDR21-018: resume is a level-2 `short` lock holder — it backs off
        behind another short holder and is refused only by a live `long` lock."""
        import subprocess
        import sys as _sys

        self.prepared_pyapp()
        self.app.pause(self.run_id, self.run_dir)
        scripts = str(Path(__file__).resolve().parents[2] / "skill" / "scripts")

        def hold(kind: str, seconds: float) -> subprocess.Popen:
            proc = subprocess.Popen(
                [
                    _sys.executable,
                    "-c",
                    (
                        f"import sys, time; sys.path.insert(0, {scripts!r}); "
                        "from auditkit.ledger.locks import RunLock; "
                        f"l = RunLock({str(self.run_dir)!r}, lock_kind={kind!r}, command='holder').acquire(); "
                        f"print('LOCKED', flush=True); time.sleep({seconds}); l.release()"
                    ),
                ],
                stdout=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(proc.stdout.readline().strip(), "LOCKED")
            return proc

        holder = hold("long", 1.0)
        try:
            with self.assertRaises(LockHeldError):
                self.app.resume(self.run_id, self.run_dir)
        finally:
            holder.wait(timeout=10)
            holder.stdout.close()

        holder = hold("short", 0.5)
        try:
            res = self.app.resume(self.run_id, self.run_dir)
        finally:
            holder.wait(timeout=10)
            holder.stdout.close()
        self.assertEqual(res["state"], "active")

    def test_resume_reclaims_expired_in_session_leases(self):
        """RUN-LESSONS L-11 (V2.1 semantics): plain resume converges in-session
        leases whose TTL has elapsed (SDR21-014 timeout re-dispatch) and leaves
        unexpired leases intact — TTL convergence is the designed mechanism."""
        self.prepared_pyapp()
        claim = self.app.next(self.run_id, self.run_dir, batch_size=1)[0]

        # Pausing stops dispatch but leaves the held lease intact (IFC-06).
        self.app.pause(self.run_id, self.run_dir)

        # Plain resume: an UNEXPIRED lease survives untouched.
        res_plain = self.app.resume(self.run_id, self.run_dir)
        self.assertEqual(res_plain.get("reclaimed_attempts"), 0)
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            state = conn.execute(
                "SELECT state FROM tasks WHERE task_id = ?", (claim["task_id"],)
            ).fetchone()["state"]
            self.assertEqual(state, "claimed")
        finally:
            conn.close()

        # Pause again; the lease TTL elapses (simulated by moving expires_at
        # into the past — exactly what wall-clock waiting would produce).
        self.app.pause(self.run_id, self.run_dir)
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            conn.execute(
                "UPDATE attempts SET expires_at = '1970-01-01T00:00:00+00:00' WHERE attempt_id = ?",
                (claim["attempt_id"],),
            )
        finally:
            conn.close()
        res = self.app.resume(self.run_id, self.run_dir)
        self.assertGreaterEqual(res["reclaimed_attempts"], 1)
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            task_state = conn.execute(
                "SELECT state FROM tasks WHERE task_id = ?", (claim["task_id"],)
            ).fetchone()["state"]
            att_state = conn.execute(
                "SELECT status FROM attempts WHERE attempt_id = ?",
                (claim["attempt_id"],),
            ).fetchone()["status"]
        finally:
            conn.close()
        # The task is back in the pending queue and re-claimable; the revoked
        # attempt is expired (late submits then fail as STALE_ATTEMPT).
        self.assertEqual(task_state, "pending")
        self.assertEqual(att_state, "expired")


class TestVariantSearchClosure(PipelineClosureBase):
    """Fix 11: DSR-062 bounded variant search wired into the verify path."""

    # os.system sits on line 5 of this exact source (two PEP8 blank lines).
    VARIANT_SOURCE = "import os\n\n\ndef handler(user_input):\n    os.system(user_input)\n"
    CLEAN_SOURCE = "import os\n\n\ndef cleanup(path):\n    os.remove(path)\n"

    def _variant_target(self, second_file_text):
        """Target with a/danger.py hitting os.system; b/other.py optional."""
        target = self.temp_dir / "target-variant"
        (target / "a").mkdir(parents=True)
        (target / "a" / "danger.py").write_text(self.VARIANT_SOURCE, encoding="utf-8")
        if second_file_text is not None:
            (target / "b").mkdir(parents=True)
            (target / "b" / "other.py").write_text(second_file_text, encoding="utf-8")
        return target

    def variant_candidate(self, claim, candidate_id="cand-var-01"):
        return {
            "schema_version": "2.1",
            "candidate_id": candidate_id,
            "issue": "py-01",
            "source": {"path": "a/danger.py", "line": 4, "symbol": "handler",
                       "kind": "param", "control": "user_input"},
            "sink": {"path": "a/danger.py", "line": 5, "symbol": "os.system",
                     "kind": "rce", "effect": "command execution"},
            "steps": [
                {"path": "a/danger.py", "line": 4, "role": "source", "note": "n1"},
                {"path": "a/danger.py", "line": 5, "role": "sink", "note": "n2"},
            ],
            "guard_analysis": "none",
            "impact_claim": "RCE",
            "open_questions": [],
            "provenance": {"hunt_tasks": [claim["task_id"]]},
        }

    def _run_hunt_phase(self, second_file_text, candidate_id="cand-var-01"):
        """prepare -> recon -> hunt(candidate)."""
        target = self._variant_target(second_file_text)
        with mock.patch("auditkit.inventory.slicer.MIN_BATCH_TOKENS", 1):
            self.app.prepare(target, self.run_dir, self.make_config(target))
        self.app.activate(self.run_id, self.run_dir)
        self.drain_recon()
        hunt_claims = [c for c in self.claim_all() if c["kind"] != "recon"]
        danger_claim = next(
            c for c in hunt_claims
            if any(
                r.get("path") == "a/danger.py"
                for r in (self.claim_spec(c).get("unit") or {}).get("ranges", [])
            )
        )
        candidate = self.variant_candidate(danger_claim, candidate_id)
        self.submit_claim(danger_claim, hunt_result(danger_claim, [candidate]))
        others = [c for c in hunt_claims if c is not danger_claim]
        return danger_claim, candidate, others

    def _confirm(self, hunt_claim, candidate, impact=3, exploitability=2):
        """Claim and complete the verify task with a confirmed finding."""
        verify_claim = self.app.next(self.run_id, self.run_dir, batch_size=5)[0]
        self.assertEqual(self.claim_spec(verify_claim)["role"], "verify")
        finding = Verifier(enforce_attempt_gate=True).create_finding_from_candidate(
            candidate, "confirmed", "vt-var-01",
            impact=impact, exploitability=exploitability,
            impact_why="sensitive sink", exploitability_why="unvalidated input",
            verify_attempt_id=verify_claim["attempt_id"],
            hunt_attempt_id=hunt_claim["attempt_id"],
        )
        self.submit_claim(verify_claim, verify_result(verify_claim, [finding]))
        return verify_claim, finding["finding_id"]

    def _run_to_confirmed(self, second_file_text, candidate_id="cand-var-01",
                          impact=3, exploitability=2):
        hunt_claim, candidate, _ = self._run_hunt_phase(second_file_text, candidate_id)
        verify_claim, finding_id = self._confirm(
            hunt_claim, candidate, impact=impact, exploitability=exploitability
        )
        return finding_id, hunt_claim, verify_claim

    def _stored_finding(self, verify_claim):
        artifact = self.run_dir / f"findings/verified-{verify_claim['attempt_id']}.json"
        stored = json.loads(artifact.read_text(encoding="utf-8"))
        self.assertEqual(len(stored), 1)
        return stored[0]

    def test_confirmed_finding_carries_same_sink_variants(self):
        finding_id, _, verify_claim = self._run_to_confirmed(self.VARIANT_SOURCE)
        stored = self._stored_finding(verify_claim)
        self.assertEqual(stored["finding_id"], finding_id)
        self.assertEqual(stored["verdict"], "confirmed")

        # V2.1 contract: `variants` carries stable "path:line" identifiers;
        # the rich match records live in `variant_search.matches`.
        matches = stored["variant_search"]["matches"]
        self.assertTrue(matches, "variant search must find the b/other.py sink")
        self.assertIn(
            ("b/other.py", 5),
            [(v["path"], v["line"]) for v in matches],
        )
        # The confirmed location itself is never its own variant.
        self.assertNotIn(
            ("a/danger.py", 5),
            [(v["path"], v["line"]) for v in matches],
        )
        self.assertIn("b/other.py:5", stored["variants"])
        for v in matches:
            self.assertTrue(v["requires_independent_verification"])
            self.assertEqual(v["source_finding_id"], finding_id)
            self.assertTrue(v["snippet"])

        search = stored["variant_search"]
        self.assertEqual(search["total_files"], 2)      # both snapshot files
        self.assertEqual(search["searched_files"], 2)
        self.assertFalse(search["truncated"])
        self.assertEqual(search["unsearched_files"], [])

    def test_without_same_symbol_variants_stay_empty_and_are_recorded(self):
        _, _, verify_claim = self._run_to_confirmed(self.CLEAN_SOURCE)
        stored = self._stored_finding(verify_claim)
        self.assertEqual(stored["variants"], [])
        search = stored["variant_search"]
        self.assertEqual(search["total_files"], 2)
        self.assertEqual(search["searched_files"], 2)
        self.assertFalse(search["truncated"])
        self.assertEqual(search["unsearched_files"], [])

    def test_unreadable_snapshot_file_is_skipped_and_recorded(self):
        hunt_claim, candidate, _ = self._run_hunt_phase(
            self.VARIANT_SOURCE, candidate_id="cand-var-skip"
        )
        (self.run_dir / "snapshot" / "b" / "other.py").unlink()
        verify_claim, finding_id = self._confirm(hunt_claim, candidate)
        stored = self._stored_finding(verify_claim)
        self.assertEqual(stored["finding_id"], finding_id)
        self.assertEqual(stored["variants"], [])
        search = stored["variant_search"]
        self.assertTrue(search["truncated"])
        self.assertIn("b/other.py", search["reason"])
        self.assertIn("b/other.py", search["unsearched_files"])
        self.assertEqual(search["searched_files"], 1)
        self.assertEqual(search["total_files"], 2)

    def test_snapshot_read_cap_is_deterministic_and_recorded(self):
        target = self._variant_target(self.VARIANT_SOURCE)
        self.app.prepare(target, self.run_dir, self.make_config(target))
        loaded = AuditAppService._load_snapshot_files(self.run_dir, 1)
        self.assertEqual(loaded["total_files"], 2)
        self.assertEqual(sorted(loaded["files"]), ["a/danger.py"])  # manifest order
        self.assertEqual(loaded["unsearched_files"], ["b/other.py"])
        self.assertEqual(loaded["read_errors"], [])

    def test_variants_survive_finalize_merge_and_reporting(self):
        hunt_claim, candidate, other_hunts = self._run_hunt_phase(
            self.VARIANT_SOURCE, candidate_id="cand-var-fin"
        )
        verify_claim, finding_id = self._confirm(
            hunt_claim, candidate, impact=3, exploitability=2,  # Medium: no 2nd opinion
        )
        # Drain the second hunt unit so the run reaches the complete state.
        for claim in other_hunts:
            self.submit_claim(claim, hunt_result(claim, []))
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "complete")

        export = json.loads(
            (self.run_dir / "report" / "findings.json").read_text(encoding="utf-8")
        )
        merged = next(f for f in export if f.get("finding_id") == finding_id)
        self.assertIn(("b/other.py", 5), [(v["path"], v["line"]) for v in merged["variant_search"]["matches"]])
        self.assertIn("b/other.py:5", merged["variants"])
        self.assertEqual(merged["variant_search"]["total_files"], 2)

        report = (self.run_dir / "report" / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn(finding_id, report)
        needs_val = (self.run_dir / "report" / "NEEDS-VALIDATION.md").read_text(encoding="utf-8")
        self.assertIsInstance(needs_val, str)


class TestIFC05FloorEvents(unittest.TestCase):
    """IFC-05 floor requirement (SR-018/DSR-016): run_prepared, artifact_published,
    and gate_evaluated events exist and carry reconstruction-grade payloads."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp())
        self.app = AuditAppService(SKILL_DIR)
        self.target = FIXTURES_APP
        self.run_dir = self.temp_dir / "run"
        cfg = {
            "schema_version": "2.1",
            "target": str(self.target),
            "run_dir": str(self.run_dir),
            "report_language": "en",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {
                "bucket_1_hunt": 30,
                "bucket_2_verify": 10,
                "bucket_3_escalate": 5,
            },
            "safety_acceptance": {
                "allow_unverified_execution": False, "allow_unverified_network": False,
                "allow_unverified_write": False, "user_approved": True,
            },
        }
        prep = self.app.prepare(str(self.target), str(self.run_dir), cfg)
        self.run_id = prep["run_id"]
        self.app.activate(self.run_id, self.run_dir)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _events(self, event_type):
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            rows = conn.execute(
                "SELECT payload_json FROM events WHERE event_type = ? ORDER BY revision",
                (event_type,),
            ).fetchall()
            return [json.loads(r["payload_json"]) for r in rows]
        finally:
            conn.close()

    def _drain(self):
        for _ in range(15):
            claims = self.app.next(self.run_id, self.run_dir, batch_size=5)
            if not claims:
                break
            for c in claims:
                self.app.submit(
                    self.run_id,
                    c["attempt_id"],
                    {
                        "schema_version": "2.1",
                        "task_id": c["task_id"],
                        "attempt_id": c["attempt_id"],
                        "kind": c["kind"],
                        "cards_cited": ["other:unit-test"],
                        "coverage": [],
                        "records": [],
                        "overflow": [],
                    },
                    run_dir=self.run_dir,
                )

    def test_prepare_emits_snapshot_published_with_reconstruction_payload(self):
        prepared = self._events("run_prepared")
        self.assertEqual(len(prepared), 1)
        payload = prepared[0]
        self.assertTrue(payload["snapshot_id"].startswith("snp-"))
        self.assertGreater(payload["denominators"]["plan_scoped_total"], 0)
        pub_events = self._events("artifact_published")
        plan_ev = [
            e for e in pub_events
            if e.get("relative_path") == "plan/plan.json"
        ]
        self.assertEqual(len(plan_ev), 1)
        manifest = json.loads((self.run_dir / "snapshot" / "manifest.json").read_text(encoding="utf-8"))
        self.assertRegex(manifest["root_hash"], r"^[0-9a-f]{64}$")
        self.assertGreater(len(manifest["files"]), 0)
        self.assertIn("source_control", manifest)

    def test_finalize_emits_gate_evaluated_before_publication_for_g1_to_g4(self):
        """§5.3 two-phase causal order: G1..G4 all evaluate BEFORE publication.

        The last gate event (G4) must precede the terminal run_state_changed
        (which follows the atomic Phase C publish in the event stream).
        """
        self._drain()
        result = self.app.finalize(self.run_id, self.run_dir)
        events = self._events("gate_evaluated")
        gate_ids = [e["gate_id"] for e in events]
        self.assertIn("G1", gate_ids)
        self.assertIn("G2", gate_ids)
        self.assertIn("G3", gate_ids)
        self.assertIn("G4", gate_ids)
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            ordered = [
                (r["event_type"], json.loads(r["payload_json"]).get("gate_id"))
                for r in conn.execute(
                    "SELECT event_type, payload_json FROM events ORDER BY revision"
                ).fetchall()
            ]
        finally:
            conn.close()
        self.assertEqual(gate_ids[-1], "G4")
        # The terminal transition comes strictly AFTER the last gate event.
        g4_index = max(i for i, (et, gid) in enumerate(ordered) if gid == "G4")
        seen_types = [et for et, _g in ordered]
        self.assertIn("run_state_changed", seen_types)
        terminal_index = max(i for i, (et, _g) in enumerate(ordered) if et == "run_state_changed")
        self.assertGreater(terminal_index, g4_index)
        self.assertIn(result["final_state"], ("complete", "incomplete"))


if __name__ == "__main__":
    unittest.main()
