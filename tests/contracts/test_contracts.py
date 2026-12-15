"""Tests for v2.1 contracts: SchemaValidator, strip_x_keys, SemanticValidator, errors, and GateEngine."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from auditkit.contracts.errors import (
    AuditError,
    BudgetExhaustedError,
    CircuitOpenError,
    ContentConflictError,
    FsUnsupportedError,
    GateFailedError,
    HostAuthError,
    InvalidInputError,
    LedgerCorruptError,
    LockHeldError,
    PathEscapeError,
    ProbeRefusedError,
    RegistryUnregisteredError,
    SandboxUnavailableError,
    SchemaLoadError,
    SnapshotDriftError,
    StaleAttemptError,
    StateError,
    ValidationRejected,
    VersionMismatchError,
    get_exit_code,
)
from auditkit.contracts.gates import GateCheck, GateEngine, GateVerdict
from auditkit.contracts.schema_validator import (
    SchemaValidator,
    collect_x_untrusted_derived_paths,
    load_schema,
    strip_x_keys,
    validate,
    validate_or_reject,
)
from auditkit.contracts.semantic_validator import calculate_severity, calculate_urgency, calculate_validation_priority, compute_finding_fingerprint, downgrade_to_e1, semantic_check


def _sample_finding(**overrides):
    sink_path = "src/exec.py"
    sink_symbol = "run_cmd"
    issue_id = "cmd_injection"
    source_kind = "http_param"
    fp_digest = compute_finding_fingerprint(issue_id, sink_path, sink_symbol, source_kind)
    base = {
        "schema_version": "2.1",
        "finding_id": "F-001",
        "run_id": "run-1",
        "candidate_refs": ["cand-1"],
        "fingerprint": {
            "algo": "sha256",
            "digest": fp_digest,
            "issue_id": issue_id,
            "normalized_sink_path": sink_path,
            "normalized_sink_symbol": sink_symbol,
            "source_kind": source_kind,
        },
        "title": "Command Injection",
        "issue": issue_id,
        "languages": ["Python"],
        "source": {
            "path": "src/handler.py",
            "line": 2,
            "symbol": "user_cmd",
            "kind": source_kind,
            "control": "attacker_controlled",
        },
        "sink": {
            "path": sink_path,
            "line": 2,
            "symbol": sink_symbol,
            "kind": "command_exec",
            "effect": "arbitrary_cmd",
        },
        "steps": [
            {"path": "src/handler.py", "line": 2, "role": "source", "note": "reads user_cmd"},
            {"path": sink_path, "line": 2, "role": "sink", "note": "calls run_cmd"},
        ],
        "anchors": [
            {
                "snapshot_id": "snp-1",
                "path": sink_path,
                "line_start": 1,
                "line_end": 2,
                "file_sha256": "a" * 64,
                "symbol": sink_symbol,
            }
        ],
        "remediation": {"summary": "Pass argument array without shell"},
        "rating": {
            "impact": 4,
            "exploitability": 4,
            "factor_reasons": {
                "impact_why": "Full RCE",
                "exploitability_why": "Unauthenticated HTTP parameter",
            },
            "calculated_severity": "Critical",
            "calculated_urgency": "P0",
            "final_severity": "Critical",
            "final_urgency": "P0",
        },
        "verdict": "confirmed",
        "evidence_level": "E2",
        "provenance": {
            "candidates": ["cand-1"],
            "hunt_tasks": ["task-hunt-1"],
            "hunt_attempt_ids": ["att-hunt-1"],
            "verify_tasks": ["task-verify-1"],
            "verify_attempt_id": "att-verify-2",
        },
    }
    base.update(overrides)
    return base


class TestContractsV21(unittest.TestCase):

    def test_error_exit_code_tiers(self):
        self.assertEqual(LedgerCorruptError("db").exit_code, 1)
        self.assertEqual(SnapshotDriftError("drift").exit_code, 1)
        self.assertEqual(VersionMismatchError("1.0").exit_code, 2)
        self.assertEqual(SchemaLoadError("bad").exit_code, 2)
        self.assertEqual(InvalidInputError("arg").exit_code, 2)
        self.assertEqual(RegistryUnregisteredError("evt").exit_code, 2)
        self.assertEqual(StateError("paused").exit_code, 3)
        self.assertEqual(LockHeldError("busy", holder_pid=123).exit_code, 3)
        self.assertEqual(StaleAttemptError("old").exit_code, 3)
        self.assertEqual(ContentConflictError("diff").exit_code, 3)
        self.assertEqual(BudgetExhaustedError("zero", bucket="bucket_1_hunt").exit_code, 3)
        self.assertEqual(ValidationRejected("bad").exit_code, 4)
        self.assertEqual(GateFailedError("g1").exit_code, 4)
        self.assertEqual(PathEscapeError("esc").exit_code, 5)
        self.assertEqual(FsUnsupportedError("nfs").exit_code, 5)
        self.assertEqual(ProbeRefusedError("flag").exit_code, 5)
        self.assertEqual(SandboxUnavailableError("no_ns").exit_code, 5)
        self.assertEqual(HostAuthError("401").exit_code, 5)
        self.assertEqual(CircuitOpenError("tripped").exit_code, 5)
        self.assertEqual(get_exit_code(RuntimeError("unexpected")), 1)
        self.assertEqual(get_exit_code(AuditError("base")), 1)

    def test_schema_validator_supported_keywords_and_x_passthrough(self):
        schema = {
            "type": "object",
            "x-note": "allowed read-only annotation",
            "required": ["id", "count"],
            "additionalProperties": False,
            "properties": {
                "id": {"type": "string", "minLength": 2},
                "count": {"type": "integer", "minimum": 0},
                "derived": {"type": "string", "x-untrusted-derived": True},
            },
        }
        self.assertEqual(collect_x_untrusted_derived_paths(schema), ["derived"])
        self.assertEqual(validate({"id": "item1", "count": 5}, schema), [])

        errs = validate({"id": "item1", "count": True}, schema)
        self.assertTrue(errs)
        self.assertEqual(errs[0].rule_id, "type")
        self.assertIn("integer", errs[0].message)

        stripped = strip_x_keys(schema)
        self.assertNotIn("x-note", stripped)
        self.assertNotIn("x-untrusted-derived", stripped["properties"]["derived"])
        self.assertEqual(
            [v.to_dict() for v in validate({"id": "x", "count": -1}, stripped)],
            [v.to_dict() for v in validate({"id": "x", "count": -1}, schema)],
        )

    def test_schema_load_error_rejects_unsupported_non_x_keyword(self):
        with self.assertRaises(SchemaLoadError):
            SchemaValidator({"type": "string", "unsupportedKeywordXYZ": True})

        schema = {
            "type": "object",
            "properties": {
                "meta": {
                    "type": "object",
                    "additionalProperties": {"type": "string", "frobnicateXYZ": 1},
                },
            },
        }
        with self.assertRaises(SchemaLoadError) as ctx:
            SchemaValidator(schema)
        self.assertIn("frobnicateXYZ", str(ctx.exception))
        self.assertEqual(ctx.exception.details["path"], "#/properties/meta/additionalProperties")

        with self.assertRaises(SchemaLoadError):
            load_schema("nonexistent_schema_99")

    def test_validate_or_reject_writes_validation_json(self):
        schema = load_schema("unit")
        tmp = tempfile.mkdtemp(prefix="v21-val-")
        try:
            val_file = Path(tmp) / "tasks" / "t-1" / "validation.json"
            with self.assertRaises(ValidationRejected) as ctx:
                validate_or_reject(
                    {"schema_version": "2.1", "unit_id": "u1"},
                    schema,
                    validation_path=val_file,
                    task_id="t-1",
                    attempt_id="a-1",
                )
            self.assertEqual(ctx.exception.exit_code, 4)
            self.assertTrue(val_file.is_file())
            logged = json.loads(val_file.read_text(encoding="utf-8"))
            self.assertEqual(logged["task_id"], "t-1")
            self.assertEqual(logged["attempt_id"], "a-1")
            self.assertTrue(logged["violations"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_semantic_rating_matrix_all_16_cells(self):
        expectations = {
            (4, 4): ("Critical", "P0"),
            (4, 3): ("High", "P1"),
            (4, 2): ("High", "P1"),
            (4, 1): ("Medium", "P2"),
            (3, 4): ("High", "P0"),
            (3, 3): ("High", "P1"),
            (3, 2): ("Medium", "P2"),
            (3, 1): ("Low", "P3"),
            (2, 4): ("Medium", "P1"),
            (2, 3): ("Medium", "P2"),
            (2, 2): ("Low", "P3"),
            (2, 1): ("Low", "P3"),
            (1, 4): ("Low", "P2"),
            (1, 3): ("Low", "P2"),
            (1, 2): ("Low", "P3"),
            (1, 1): ("Info", "P3"),
        }
        for (i, x), (sev, urg) in expectations.items():
            self.assertEqual(calculate_severity(i, x), sev)
            self.assertEqual(calculate_urgency(sev, x), urg)
        self.assertEqual(calculate_validation_priority(4, 4), "V1")

    def test_semantic_closed_verdict_evidence_matrix_and_e3_rules(self):
        # 1. confirmed + E1 rejected
        f_conf_e1 = _sample_finding(evidence_level="E1")
        v1 = semantic_check("finding", f_conf_e1, {"current_run_id": "run-1"})
        self.assertTrue(any(v.rule_id == "verdict_evidence_matrix" for v in v1))

        # 2. rejected + E3 rejected
        f_rej_e3 = _sample_finding(
            verdict="rejected",
            evidence_level="E3",
            counter_evidence={
                "rationale": "sanitized",
                "anchors": [{"snapshot_id": "s1", "path": "a.py", "line_start": 1, "line_end": 1, "file_sha256": "a" * 64, "symbol": "x"}],
            },
        )
        v2 = semantic_check("finding", f_rej_e3, {"current_run_id": "run-1"})
        self.assertTrue(any(v.rule_id == "verdict_evidence_matrix" for v in v2))

        # 3. E3 without prove_record rejected
        f_e3_noprov = _sample_finding(evidence_level="E3")
        v3 = semantic_check("finding", f_e3_noprov, {"current_run_id": "run-1"})
        self.assertTrue(any(v.rule_id == "e3_requires_prove_record" for v in v3))

        # 4. E3 with valid ProveRecord & on-disk file accepted
        tmp = tempfile.mkdtemp(prefix="v21-e3-")
        try:
            run_dir = Path(tmp)
            prove_rel = "prove/F-001.json"
            (run_dir / "prove").mkdir(parents=True)
            (run_dir / prove_rel).write_text('{"ok": true}', encoding="utf-8")
            f_e3_ok = _sample_finding(
                evidence_level="E3",
                prove_record={
                    "prove_id": "prv-1",
                    "finding_id": "F-001",
                    "attempt_id": "att-prove-3",
                    "sandbox_verified": True,
                    "sandbox_checks": {
                        "no_network": True,
                        "readonly_target": True,
                        "tmpdir_only": True,
                        "resource_caps": True,
                    },
                    "exit_code": 0,
                    "artifact_path": prove_rel,
                },
                provenance={
                    "candidates": ["cand-1"],
                    "hunt_tasks": ["task-hunt-1"],
                    "hunt_attempt_ids": ["att-hunt-1"],
                    "verify_tasks": ["task-verify-1"],
                    "verify_attempt_id": "att-verify-2",
                    "prove_tasks": ["task-prove-1"],
                },
            )
            self.assertEqual(
                semantic_check("finding", f_e3_ok, {"current_run_id": "run-1", "run_dir": run_dir}),
                [],
            )

            # Single-sink downgrade always moves E3 -> E1, never E3 -> E2
            downgraded = downgrade_to_e1(f_e3_ok, "missing rating detail")
            self.assertEqual(downgraded["evidence_level"], "E1")
            self.assertEqual(downgraded["verdict"], "needs_validation")
            self.assertNotIn("prove_record", downgraded)
            self.assertEqual(downgraded["evidence_history"][-1]["to_level"], "E1")

            # Direct E3 -> E2 in evidence_history rejected
            f_bad_hist = _sample_finding(
                evidence_history=[
                    {"from_level": "E3", "to_level": "E2", "attempt_id": "att-2", "reason": "bypass"}
                ]
            )
            v_hist = semantic_check("finding", f_bad_hist)
            self.assertTrue(any(v.rule_id == "evidence_monotonic_transition" for v in v_hist))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_semantic_same_attempt_and_strong_anchor_symbol_check(self):
        # Same hunt/verify attempt rejected
        f_self = _sample_finding(
            provenance={
                "candidates": ["cand-1"],
                "hunt_tasks": ["t-h"],
                "hunt_attempt_ids": ["att-same"],
                "verify_tasks": ["t-v"],
                "verify_attempt_id": "att-same",
            }
        )
        v_self = semantic_check("finding", f_self)
        self.assertTrue(any(v.rule_id == "self_verify_same_attempt" for v in v_self))

        # Snapshot reader rejects fabricated symbol not on cited line
        files = {"src/exec.py": "def helper():\n    return 42\n"}
        v_sym = semantic_check("finding", _sample_finding(), {"file_reader": lambda p: files.get(p)})
        self.assertTrue(any(v.rule_id == "anchor_symbol_not_found" for v in v_sym))

        # Matching symbol passes
        files_ok = {"src/exec.py": "def helper(x):\n    return run_cmd(x)\n"}
        self.assertEqual(
            semantic_check("finding", _sample_finding(), {"file_reader": lambda p: files_ok.get(p)}),
            [],
        )

        # rejected without counter_evidence anchor rejected
        f_rej_no_anc = _sample_finding(
            verdict="rejected",
            evidence_level="E1",
            counter_evidence={"rationale": "not reachable", "anchors": []},
        )
        v_rej = semantic_check("finding", f_rej_no_anc)
        self.assertTrue(any(v.rule_id == "rejected_anchor_required" for v in v_rej))

    def test_gate_engine_g0_through_g4_and_na_reason(self):
        engine = GateEngine()
        manifest = {
            "root_hash": "a" * 64,
            "files": [{"path": "main.py"}],
            "excluded": [{"path": ".git", "rule": "vcs_hygiene", "reason": "vcs dir"}],
            "denominators": {"snapshot_total": 10, "plan_scoped_total": 5},
        }
        plan = {"units": [{"unit_id": "u1"}], "coverage_strategy": "tiered"}

        buckets = {
            "bucket_1_hunt": {"limit": 10},
            "bucket_2_verify": {"limit": 5},
            "bucket_3_escalate": {"limit": 4},
        }
        g0 = engine.evaluate("run-1", "G0", {"manifest": manifest, "plan": plan, "three_roots_verified": True, "buckets": buckets, "revision": 1})
        self.assertEqual(g0.status, "pass")

        # G0-5 fails closed when the budget context is missing entirely
        g0_no_buckets = engine.evaluate("run-1", "G0", {"manifest": manifest, "plan": plan, "three_roots_verified": True, "revision": 1})
        self.assertEqual(g0_no_buckets.status, "fail")
        self.assertTrue(any(c.check_id == "G0-5" and c.status == "fail" for c in g0_no_buckets.checks))

        # G0 fails closed when three_roots_verified is omitted or False
        g0_omitted = engine.evaluate("run-1", "G0", {"manifest": manifest, "plan": plan, "revision": 1})
        self.assertEqual(g0_omitted.status, "fail")

        # G0 fails when exclusions lack rule
        bad_manifest = dict(manifest, excluded=[{"path": ".git", "reason": "vcs dir"}])
        g0_bad = engine.evaluate("run-1", "G0", {"manifest": bad_manifest, "plan": plan, "three_roots_verified": True, "revision": 1})
        self.assertEqual(g0_bad.status, "fail")

        # G1 filters out continuation children from original unit denominator
        g1_units = [
            {"unit_id": "u-orig-1", "batch_kind": "standard"},
            {"unit_id": "cont:u-orig-1:1", "batch_kind": "continuation", "parent_unit_id": "u-orig-1"},
        ]
        g1 = engine.evaluate(
            "run-1",
            "G1",
            {"plan_units": g1_units, "completed_unit_ids": {"u-orig-1"}, "revision": 1},
        )
        self.assertEqual(g1.status, "pass")
        # RUN-LESSONS D3b: skipped declarations are disclosed residual — the
        # gate passes and NAMES the count; the actionable book (unmet) still
        # blocks.
        g1_skipped = engine.evaluate(
            "run-1",
            "G1",
            {
                "plan_units": g1_units,
                "completed_unit_ids": {"u-orig-1"},
                "skipped_ranges": [{"path": "a.py", "line_start": 1, "line_end": 5, "reason": "truncated"}],
                "revision": 1,
            },
        )
        self.assertEqual(g1_skipped.status, "pass")
        self.assertIn(
            "skipped_ranges=1",
            [c for c in g1_skipped.checks if c.check_id == "G1-2"][0].message,
        )
        g1_gap = engine.evaluate(
            "run-1",
            "G1",
            {
                "plan_units": g1_units,
                "completed_unit_ids": {"u-orig-1"},
                "unmet_context_units": ["u-orig-1"],
                "revision": 1,
            },
        )
        self.assertEqual(g1_gap.status, "fail")
        self.assertIn("unmet_context_units=1", g1_gap.reason or "")

        # G2 conservation + second opinion enforcement
        g2_fail = engine.evaluate(
            "run-1",
            "G2",
            {
                "total_verify_tasks": 2,
                "verified_done": 1,
                "quarantined_verify": 0,
                "unverified_on_halt": 0,
                "findings": [_sample_finding()],
                "revision": 2,
            },
        )
        self.assertEqual(g2_fail.status, "fail")

        f_with_so = _sample_finding(second_opinion={"status": "completed", "strategy": "heterogeneous"})
        g2_pass = engine.evaluate(
            "run-1",
            "G2",
            {
                "total_verify_tasks": 1,
                "verified_done": 1,
                "quarantined_verify": 0,
                "unverified_on_halt": 0,
                "findings": [f_with_so],
                "revision": 2,
            },
        )
        self.assertEqual(g2_pass.status, "pass")

        # G2-2 in isolation (conservation consistent): a confirmed High/Critical
        # finding fails G2 exactly when no completed second opinion is recorded;
        # both accepted strategies (heterogeneous corroboration, single-model
        # reverse challenge) satisfy it.
        def _g2(finding):
            verdict = engine.evaluate("run-1", "G2", {
                "total_verify_tasks": 1, "verified_done": 1, "quarantined_verify": 0,
                "unverified_on_halt": 0, "findings": [finding], "revision": 2,
            })
            return verdict.status, {c.check_id: c.status for c in verdict.checks if c.check_id == "G2-2"}

        self.assertEqual(_g2(_sample_finding()), ("fail", {"G2-2": "fail"}))
        self.assertEqual(_g2(_sample_finding(second_opinion={})), ("fail", {"G2-2": "fail"}))
        self.assertEqual(
            _g2(_sample_finding(second_opinion={"resolution": "corroborated", "strategy": "heterogeneous"})),
            ("pass", {"G2-2": "pass"}),
        )
        self.assertEqual(
            _g2(_sample_finding(second_opinion={"resolution": "reverse_challenge_reviewed"})),
            ("pass", {"G2-2": "pass"}),
        )
        # A conflict-demoted finding is no longer confirmed: G2-2 is not owed.
        self.assertEqual(
            _g2(_sample_finding(verdict="needs_validation", evidence_level="E1",
                                second_opinion={"resolution": "conflict_demoted"}))[1],
            {"G2-2": "pass"},
        )

        # G3 blocks 'complete' if salvaged_from_corrupt=True
        g3_blocked = engine.evaluate(
            "run-1",
            "G3",
            {
                "report_findings_count": 1,
                "db_findings_count": 1,
                "generation_id": 1,
                "db_generation_id": 1,
                "salvaged_from_corrupt": True,
                "target_terminal": "complete",
                "revision": 3,
            },
        )
        self.assertEqual(g3_blocked.status, "fail")

        # G4 checks mandatory portable.json & export_locked (fail-closed if omitted)
        g4_bad = engine.evaluate(
            "run-1",
            "G4",
            {
                "revision_consistent": True,
                "export_sanitized_b1": True,
                "export_sanitized_b2": True,
                "portable_present": False,
                "skill_review_present": True,
                "revision": 3,
            },
        )
        self.assertEqual(g4_bad.status, "fail")

        g4_omitted = engine.evaluate(
            "run-1",
            "G4",
            {
                "revision_consistent": True,
                "export_sanitized_b1": True,
                "export_sanitized_b2": True,
                "revision": 3,
            },
        )
        self.assertEqual(g4_omitted.status, "fail")

        with self.assertRaises(InvalidInputError):
            GateVerdict("G3", "not_applicable", [], 1, reason=None)
        with self.assertRaises(InvalidInputError):
            GateCheck("G1-9", "Overflow", "not_applicable", "   ")


if __name__ == "__main__":
    unittest.main()
