"""Tests for coverage calculation, secret masking, cost metrics, and report generation.

Requirements: SWR-010(凭据不外泄), SWR-012(报告集), SWR-016(导出白名单), SWR-021(覆盖并集) / DSR-034, DSR-036, DSR-045, DSR-067, DSR-069
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from auditkit.contracts.errors import InvalidInputError, StorageError
from auditkit.ledger.artifacts import ArtifactManager
from auditkit.ledger.db import get_db_connection, init_database
from auditkit.reporting.cost import CostTracker
from auditkit.reporting.coverage import CoverageCalculator, compute_interval_union, count_covered_lines
from auditkit.reporting.generator import (
    ReportGenerator,
    SKILL_REVIEW_EXPORT_ALLOWED_ROOT_KEYS,
    SKILL_REVIEW_EXPORT_INJECTION_ALERT_KEYS,
    SKILL_REVIEW_EXPORT_LANGUAGE_STAT_KEYS,
)
from auditkit.reporting.secret_masker import mask_csv_text, mask_json_text, mask_secrets

SECRET_VALUE = "supersecretpassword99"
SECRET_SNIPPET = f"password = '{SECRET_VALUE}'"
REDACT_MARKER = "[REDACTED_PASSWORD]"

# The §9.3 report set — paths are run-directory relative. The skill
# self-review is NOT part of it: design §10.1 keeps it in its own
# skill-review/ dossier directory (see SELF_REVIEW_MEDIA below).
REPORT_MEDIA = [
    "report/REPORT.md",
    "report/findings.json",
    "report/NEEDS-VALIDATION.md",
    "report/COVERAGE.md",
    "report/coverage.csv",
    "report/AUDIT-TRAIL.md",
    "report/COST.md",
]
SELF_REVIEW_MEDIA = [
    "skill-review/SKILL-REVIEW.md",
]


def sample_findings():
    return [{
        "schema_version": "1.0",
        "finding_id": "F-001",
        "candidate_refs": ["c1"],
        "verdict": "confirmed",
        "evidence_level": "E2",
        "title": "Unsafe Deserialization",
        "issue": "py-01",
        "languages": ["python"],
        "source": {"path": "upload.py", "line": 10, "kind": "http"},
        "sink": {"path": "state.py", "line": 50, "kind": "pickle"},
        "steps": [
            {"path": "upload.py", "line": 10, "role": "source", "note": "read request body"},
            {"path": "state.py", "line": 50, "role": "sink", "note": f"unpickle; {SECRET_SNIPPET}"},
        ],
        "rating": {
            "impact": 4, "exploitability": 4,
            "calculated_severity": "Critical", "calculated_urgency": "P0",
            "final_severity": "Critical", "final_urgency": "P0",
            "factor_reasons": {"impact_why": "RCE", "exploitability_why": "Remote"},
        },
        "remediation": {"where": "state.py:50", "change": "Use JSON", "regression_test": "Reject pickle"},
        "provenance": {
            "hunt_tasks": ["HT-1"],
            "verify_tasks": ["VT-2"],
            "candidate_refs": ["C-9"],
            "attempt_ids": ["att-77"],
        },
    }]


def sample_coverage_summary():
    return {
        "total_files": 2,
        "total_inventoried_lines": 100,
        "dimension_covered_lines": {"inventoried": 100, "observed_read": 80},
        "dimension_percentages": {"inventoried": 100.0, "observed_read": 80.0},
        "file_breakdown": [
            {"path": "state.py", "language": "python", "total_lines": 100, "coverage_lines": {"inventoried": 100}}
        ],
    }


def sample_cost_metrics():
    return {
        "stage_tasks": {"hunt": 2, "verify": 1, "report": 1},
        "total_tasks": 4,
        "total_enqueued": 4,
        "total_executed": 3,
        "rates_denominator": "executed",
        "retries": 0,
        "tasks_per_kloc": 40.0,
        "tasks_per_finding": 4.0,
        "token_availability": "unavailable",
        "unavailable_reason": f"CLI does not supply token metrics; {SECRET_SNIPPET}",
    }


class ReportingTestBase(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.db_path = Path(self.temp_dir) / "events.db"
        init_database(self.db_path)
        self.conn = get_db_connection(self.db_path)

        self.run_id = "run-rep-test"
        self.conn.execute(
            """
            INSERT INTO runs (run_id, snapshot_id, state, schema_version, skill_version, knowledge_version, config_ref, revision, created_at, updated_at)
            VALUES (?, 'snp-01', 'finalizing', '1.0', '0.1.0', '1.0', 'cfg', 1, '2026-11-14T00:00:00Z', '2026-11-14T00:00:00Z')
            """,
            (self.run_id,),
        )
        self.art_mgr = ArtifactManager(self.temp_dir, self.conn)
        self.rep_dir = Path(self.temp_dir) / "report"

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.temp_dir)

    def make_generator(self, language="en", state="complete"):
        return ReportGenerator(self.run_id, "snp-01", state, self.art_mgr, report_language=language)

    def generate(self, generator=None, findings=None, coverage=None, cost=None, events=None, **kwargs):
        generator = generator or self.make_generator()
        return generator.generate_all(
            findings if findings is not None else sample_findings(),
            coverage if coverage is not None else sample_coverage_summary(),
            cost if cost is not None else sample_cost_metrics(),
            events if events is not None else [],
            **kwargs,
        )

    def read(self, fname):
        """Read a dossier file; ``fname`` is run-directory relative
        ("report/REPORT.md", "skill-review/SKILL-REVIEW.md")."""
        return (Path(self.temp_dir) / fname).read_text(encoding="utf-8")


class TestReporting(ReportingTestBase):

    def test_interval_union_algorithm(self):
        # Disjoint
        self.assertEqual(compute_interval_union([(1, 10), (20, 30)]), [(1, 10), (20, 30)])
        # Overlapping
        self.assertEqual(compute_interval_union([(1, 10), (5, 15)]), [(1, 15)])
        # Adjacent
        self.assertEqual(compute_interval_union([(1, 10), (11, 20)]), [(1, 20)])
        # Contained
        self.assertEqual(compute_interval_union([(1, 20), (5, 10)]), [(1, 20)])

        self.assertEqual(count_covered_lines([(1, 10), (5, 15)]), 15)

    def test_secret_masker(self):
        raw_text = 'Bearer my_secret_token_1234567890\napi_key = "abc1234567890123"\npassword: "supersecretpass"'
        masked = mask_secrets(raw_text)

        self.assertNotIn("my_secret_token_1234567890", masked)
        self.assertNotIn("abc1234567890123", masked)
        self.assertIn("[REDACTED_BEARER_TOKEN]", masked)
        self.assertIn("[REDACTED_API_KEY]", masked)

    def test_mask_tree_masks_nested_json_values(self):
        # DSR-069: JSON media must be masked recursively by value.
        obj = {
            "note": SECRET_SNIPPET,
            "nested": {"deep": [{"bearer": f"Bearer {SECRET_VALUE}abc123"}]},
            "count": 3,
        }
        masked = mask_json_text(json.dumps(obj))
        self.assertNotIn(SECRET_VALUE, masked)
        self.assertIn(REDACT_MARKER, masked)
        self.assertIn('"count": 3', masked)

    def test_mask_csv_masks_cells(self):
        # DSR-069: CSV media must be masked per cell.
        csv_text = f"path,line,note\na.py,1,{SECRET_SNIPPET}\n"
        masked = mask_csv_text(csv_text)
        self.assertNotIn(SECRET_VALUE, masked)
        self.assertIn(REDACT_MARKER, masked)
        self.assertIn("a.py", masked)

    # --------------------------------------------------------------- DSR-045
    def test_skill_review_json_not_exported_by_default(self):
        # DSR-045 / SWR-016: portable export is opt-in.
        gen_id = self.generate()
        self.assertTrue(gen_id.startswith("gen-"))

        for fname in REPORT_MEDIA:
            self.assertTrue(
                (Path(self.temp_dir) / fname).exists(),
                f"Missing expected report file: {fname}",
            )
        # V2.1 §3.1/§3.4: local self-review exists in skill-review/; Layer B2
        # `skill-review/portable.json` is ALWAYS persisted with export_locked=True.
        for fname in SELF_REVIEW_MEDIA:
            self.assertTrue(
                (Path(self.temp_dir) / fname).exists(),
                f"Missing expected skill-review file: {fname}",
            )
        self.assertFalse((self.rep_dir / "SKILL-REVIEW.md").exists())
        review_dir = Path(self.temp_dir) / "skill-review"
        self.assertTrue((review_dir / "portable.json").is_file())
        default_portable = json.loads(self.read("skill-review/portable.json"))
        self.assertEqual(default_portable["schema_version"], "2.1")
        self.assertTrue(default_portable["export_locked"])

    def test_skill_review_json_exported_when_explicitly_enabled(self):
        self.generate()
        exported = json.loads(self.read("skill-review/portable.json"))

        self.assertEqual(set(exported.keys()), set(SKILL_REVIEW_EXPORT_ALLOWED_ROOT_KEYS))
        # V2.1 portable_review: per-language stats and aggregate-only structures.
        for lang_stat in exported["languages"]:
            self.assertTrue(set(lang_stat.keys()).issubset(SKILL_REVIEW_EXPORT_LANGUAGE_STAT_KEYS))
        for alert in exported["injection_alerts"]:
            self.assertTrue(set(alert.keys()).issubset(SKILL_REVIEW_EXPORT_INJECTION_ALERT_KEYS))
        # Generation identity is bound from run context: digest + monotonic id.
        self.assertRegex(exported["run_id_digest"], r"^[0-9a-f]{64}$")
        self.assertIsInstance(exported["report_generation_id"], int)
        self.assertGreaterEqual(exported["report_generation_id"], 0)
        self.assertEqual(exported["export_kind"], "portable_review")
        self.assertEqual(exported["schema_version"], "2.1")
        self.assertTrue(exported["export_locked"])
        # Whitelisted statistics only; no findings detail leaked.
        dumped = json.dumps(exported)
        self.assertNotIn("Unsafe Deserialization", dumped)
        self.assertNotIn("upload.py", dumped)

    def test_skill_review_export_rejects_non_whitelisted_keys(self):
        from auditkit.reporting.generator import ReportGenerator as _RG

        with self.assertRaises(InvalidInputError) as ctx:
            _RG._enforce_export_whitelist({"schema_version": "1.0", "findings": [{"a": 1}]})
        self.assertIn("findings", str(ctx.exception))

        with self.assertRaises(InvalidInputError):
            _RG._enforce_export_whitelist({
                "schema_version": "1.0",
                "run_summary": {"run_state": "complete", "leaked_key": "x"},
            })

        with self.assertRaises(InvalidInputError):
            _RG._enforce_export_whitelist({
                "schema_version": "1.0",
                "run_summary": {"run_state": {"nested": "object"}},
            })

    # ------------------------------------------------------- DSR-069 / SWR-010
    def test_all_media_mask_secrets(self):
        self.generate()
        media = REPORT_MEDIA + SELF_REVIEW_MEDIA + ["skill-review/portable.json"]
        for fname in media:
            content = self.read(fname)
            self.assertNotIn(SECRET_VALUE, content, f"raw secret leaked in {fname}")
        # Redaction markers appear in every medium that carried the secret:
        # the step note reaches REPORT.md and findings.json, the cost
        # unavailable-reason reaches COST.md.
        for fname in ("report/REPORT.md", "report/findings.json", "report/COST.md"):
            self.assertIn(REDACT_MARKER, self.read(fname), f"expected redaction marker in {fname}")

    def test_report_contains_unrecognized_secret_risk_clause(self):
        self.generate()
        report = self.read("report/REPORT.md")
        self.assertIn("unrecognized", report.lower())
        self.assertIn("manually review", report.lower())

    # ---------------------------------------------------------------- DSR-035
    def test_finding_provenance_traceable(self):
        # DSR-035 / SWR-013: findings.json provenance must round-trip and the
        # AUDIT-TRAIL must expose hunt/verify tasks and candidate/attempt anchors.
        findings = sample_findings()
        self.generate(findings=findings)

        on_disk = json.loads(self.read("report/findings.json"))
        self.assertEqual(on_disk[0]["provenance"], findings[0]["provenance"])

        trail = self.read("report/AUDIT-TRAIL.md")
        prov = findings[0]["provenance"]
        for anchor in (
            prov["hunt_tasks"][0], prov["verify_tasks"][0],
            prov["candidate_refs"][0], prov["attempt_ids"][0],
        ):
            self.assertIn(anchor, trail, f"provenance anchor {anchor} missing from AUDIT-TRAIL")
        self.assertIn("F-001", trail)

    # ------------------------------------------------ O-03 cost denominators
    def test_cost_md_reports_enqueued_and_executed_as_two_lines(self):
        """O-03 (run lessons): COST.md labels the enqueued plan scope and the
        actually-executed count on two separate lines — a run that planned
        4464 units but processed 7 can never dress the plan up as executed
        work, and each number stays independently recomputable."""
        cost = dict(sample_cost_metrics())
        cost["total_enqueued"] = 12
        cost["total_tasks"] = 12
        cost["total_executed"] = 4
        self.generate(cost=cost)
        cost_md = self.read("report/COST.md")
        self.assertIn("**Total Enqueued Tasks**: 12", cost_md)
        self.assertIn("**Total Executed Tasks**: 4", cost_md)
        self.assertNotIn("**Total Executed Tasks**: 12", cost_md)
        self.assertNotIn("**Total Enqueued Tasks**: 4", cost_md)

    def test_cost_md_notes_unrecorded_executed_count(self):
        """A cost dict without executed counts renders the enqueued total on
        the executed line WITH the explicit not-recorded note — never as a
        silently promoted plan number."""
        cost = dict(sample_cost_metrics())
        cost.pop("total_executed")
        cost.pop("total_enqueued")
        self.generate(cost=cost)
        cost_md = self.read("report/COST.md")
        self.assertIn("**Total Executed Tasks**: 4 (executed count not recorded", cost_md)
        self.assertIn("**Total Enqueued Tasks**: 4", cost_md)

    # ------------------------------------------------- DSR-068 / SWR-012 i18n
    def test_language_en_default_headings(self):
        self.generate()  # default language is en
        report = self.read("report/REPORT.md")
        self.assertIn("Findings Summary", report)
        self.assertNotIn("发现总表", report)

    def test_language_zh_headings(self):
        self.generate(generator=self.make_generator(language="zh"))
        self.assertIn("发现总表", self.read("report/REPORT.md"))

    def test_unknown_language_falls_back_to_zh_and_is_recorded(self):
        self.generate(generator=self.make_generator(language="klingon"))
        report = self.read("report/REPORT.md")
        self.assertIn("发现总表", report)
        self.assertIn("klingon", report)  # fallback recorded in the report header
        self.assertIn("zh", report)

    def test_security_issues_md_follows_report_language_zh(self):
        """Regression (2026-12-11 external review): the zh branch keyed the
        language off ``self._lang.lang`` (attribute is ``language``), so
        getattr's default pinned SECURITY-ISSUES.md to English regardless of
        report_language."""
        self.generate(generator=self.make_generator(language="zh"))
        text = self.read("report/SECURITY-ISSUES.md")
        self.assertIn("信息安全问题总览报告", text)
        self.assertNotIn("Security Issues Summary Report", text)

    def test_security_issues_md_english_default(self):
        self.generate()
        text = self.read("report/SECURITY-ISSUES.md")
        self.assertIn("Security Issues Summary Report", text)

    def test_generation_id_in_all_attached_reports(self):
        gen_id = self.generate()
        for fname in (
            "report/REPORT.md", "report/NEEDS-VALIDATION.md", "report/COVERAGE.md",
            "report/AUDIT-TRAIL.md", "report/COST.md", "skill-review/SKILL-REVIEW.md",
        ):
            self.assertIn(gen_id, self.read(fname), f"generation id missing from {fname}")
        csv_content = self.read("report/coverage.csv")
        self.assertTrue(csv_content.startswith(f"# generation_id: {gen_id}"))

    # ------------------------------------------------ DSR-036 / SWR-012 atomic
    def test_write_failure_at_nth_file_leaves_no_mixed_generation(self):
        gen_a = self.generate()
        before_files = sorted(p.name for p in self.rep_dir.iterdir())
        before_report = self.read("report/REPORT.md")
        self.assertIn(gen_a, before_report)

        # Fail the tmp write of the Nth staged file (fsync raises on 4th call).
        real_fsync = __import__("os").fsync
        calls = {"n": 0}

        def flaky_fsync(fd):
            calls["n"] += 1
            if calls["n"] == 4:
                raise OSError("simulated disk failure")
            return real_fsync(fd)

        with mock.patch("auditkit.reporting.generator.os.fsync", side_effect=flaky_fsync):
            with self.assertRaises(StorageError):
                self.generate()

        # Old generation fully intact: same file set, same generation id.
        after_files = sorted(p.name for p in self.rep_dir.iterdir())
        self.assertEqual(before_files, after_files)
        self.assertEqual(self.read("report/REPORT.md"), before_report)
        for fname in REPORT_MEDIA:
            if fname == "report/findings.json":
                continue  # findings.json is a plain list; no generation marker by design
            self.assertIn(gen_a, self.read(fname), f"{fname} lost its generation after failed publish")
        # No staged temp leftovers.
        self.assertFalse([p.name for p in self.rep_dir.iterdir() if p.name.startswith(".tmp-stage-")])

    def test_staged_files_carry_generation_id_before_publish(self):
        # DSR-036: the pre-publish verification gate (marker check) aborts the
        # publish when a staged file lacks the generation marker.
        generator = self.make_generator()
        payloads = generator._build_payloads(
            sample_findings(), sample_coverage_summary(), sample_cost_metrics(), [],
            [], "gen-deadbeef",
        )
        # Every markdown medium and the CSV must carry the marker.
        for kind, rel_path, has_marker, content in payloads:
            if rel_path.endswith(".md") or rel_path.endswith(".csv"):
                self.assertTrue(has_marker, rel_path)
                self.assertIn(b"gen-deadbeef", content, rel_path)
            if rel_path == "report/findings.json":
                self.assertFalse(has_marker)

    # ---------------------------------------------------------------- DSR-044
    def test_skill_review_complete_scenario(self):
        stats = {
            "total_tasks": 12,
            "stage_tasks": {"recon": 2, "hunt": 6, "verify": 3, "report": 1},
            "coverage_summary": {"coverage_gaps": []},
            "cost_metrics": {"token_availability": "exact", "tasks_per_kloc": 4.5},
            "verdict_distribution": {"confirmed": 9, "needs_validation": 1, "unverified": 0},
            "knowledge_gaps": [],
            "knowledge_version": "1.0",
            "detected_languages": ["python", "go"],
            "uncovered_languages": [],
            "error_events": 0,
            "usage_missing_count": 0,
        }
        gen_id = self.generate(
            generator=self.make_generator(state="complete"),
            self_review_inputs=stats,
        )
        review = self.read("skill-review/SKILL-REVIEW.md")
        self.assertIn(gen_id, review)
        self.assertIn("No significant process or contract anomalies detected.", review)

    def test_skill_review_incomplete_scenario(self):
        stats = {
            "total_tasks": 5,
            "stage_tasks": {"recon": 1, "hunt": 4, "verify": 0, "report": 0},
            "coverage_summary": {"coverage_gaps": [{"path": "x.py"}]},
            "cost_metrics": {"token_availability": "unavailable", "unavailable_reason": "no host telemetry", "tasks_per_kloc": None},
            "verdict_distribution": {"confirmed": 1, "needs_validation": 4, "unverified": 2},
            "knowledge_gaps": ["ts-js-sinks"],
            "knowledge_version": "1.0",
            "detected_languages": ["typescript"],
            "uncovered_languages": ["ruby"],
            "error_events": 2,
            "usage_missing_count": 3,
        }
        self.generate(
            generator=self.make_generator(state="incomplete"),
            self_review_inputs=stats,
        )
        review = self.read("skill-review/SKILL-REVIEW.md")
        self.assertIn("incomplete", review)
        for category in ("flow", "coverage", "cost", "verification", "knowledge", "adaptation", "error", "usage_missing"):
            self.assertIn(category, review)

    def test_skill_review_write_failure_raises_storage_error_and_preserves_state(self):
        self.generate()  # establish a good generation first
        before = self.read("skill-review/SKILL-REVIEW.md")

        def failing_fsync(fd):
            raise OSError("simulated artifacts write failure")

        with mock.patch("auditkit.reporting.generator.os.fsync", side_effect=failing_fsync):
            with self.assertRaises(StorageError):
                self.generate()

        self.assertEqual(self.read("skill-review/SKILL-REVIEW.md"), before)

    def test_skill_review_registered_in_artifacts_table(self):
        gen_id = self.generate()
        rows = self.conn.execute(
            "SELECT kind, relative_path, generation FROM artifacts WHERE run_id = ?", (self.run_id,)
        ).fetchall()
        rel_paths = {r["relative_path"] for r in rows}
        for fname in REPORT_MEDIA:
            self.assertIn(fname, rel_paths)
        self.assertIn("skill-review/SKILL-REVIEW.md", rel_paths)
        self.assertNotIn("report/SKILL-REVIEW.md", rel_paths)
        self.assertTrue(all(r["generation"] == gen_id for r in rows))


class TestCostMetrics(unittest.TestCase):
    """DSR-067 / SWR-020 / O-03 (enqueued vs executed denominators)."""

    def test_zero_kloc_denominator_is_non_computable(self):
        tracker = CostTracker()
        tracker.record_task("hunt")
        metrics = tracker.compute_metrics(0, 0)
        self.assertIsNone(metrics["tasks_per_kloc"])
        self.assertEqual(metrics["tasks_per_kloc_status"], "non-computable")
        self.assertIn("total_lines", metrics["tasks_per_kloc_reason"])
        self.assertIsNone(metrics["tasks_per_finding"])
        self.assertEqual(metrics["tasks_per_finding_status"], "non-computable")

    def test_computable_rates(self):
        tracker = CostTracker()
        tracker.record_task("hunt")
        tracker.record_task("hunt")
        tracker.record_task("verify")
        metrics = tracker.compute_metrics(2000, 1)
        self.assertEqual(metrics["tasks_per_kloc"], 1.5)
        self.assertEqual(metrics["tasks_per_kloc_status"], "computed")
        self.assertEqual(metrics["tasks_per_finding"], 3.0)
        # O-03: this legacy tracker never recorded executed counts, so the
        # rates fall back to the enqueued total and SAY SO instead of
        # presenting the plan scope as executed work.
        self.assertEqual(metrics["rates_denominator"], "enqueued_fallback")
        self.assertIn("enqueued", metrics["tasks_per_kloc_reason"])
        self.assertIn("executed counts were not recorded", metrics["tasks_per_finding_reason"])

    def test_enqueued_and_executed_totals_are_reported_separately(self):
        """O-03 (run lessons): a run that enqueued far more work than it
        processed must report BOTH totals, and the normalized rates divide
        by the EXECUTED count with the denominator stated in the reason."""
        tracker = CostTracker()
        for _ in range(10):
            tracker.record_task("hunt")   # enqueued plan scope
        tracker.record_task("recon")
        tracker.set_executed_tasks({"hunt": 3, "recon": 1})  # work actually processed
        metrics = tracker.compute_metrics(2000, 1)

        self.assertEqual(metrics["total_enqueued"], 11)
        self.assertEqual(metrics["total_executed"], 4)
        self.assertNotEqual(metrics["total_enqueued"], metrics["total_executed"])
        self.assertEqual(metrics["rates_denominator"], "executed")
        # 4 executed tasks over 2 kLOC; the enqueued 11 must NOT leak into
        # the rate denominator.
        self.assertEqual(metrics["tasks_per_kloc"], 2.0)
        self.assertEqual(metrics["tasks_per_finding"], 4.0)
        self.assertIn("executed tasks", metrics["tasks_per_kloc_reason"])
        self.assertIn("executed tasks", metrics["tasks_per_finding_reason"])
        self.assertEqual(metrics["stage_tasks_executed"], {"hunt": 3, "recon": 1})

    def test_recorded_zero_executed_uses_a_real_zero_denominator(self):
        """A caller that tracked executions and observed ZERO of them gets a
        computed rate over a real executed denominator of 0 — not the
        enqueued fallback, and not a fabricated positive number."""
        tracker = CostTracker()
        tracker.record_task("hunt")
        tracker.record_task("hunt")
        tracker.set_executed_tasks({})
        metrics = tracker.compute_metrics(1000, 1)
        self.assertEqual(metrics["total_enqueued"], 2)
        self.assertEqual(metrics["total_executed"], 0)
        self.assertEqual(metrics["rates_denominator"], "executed")
        self.assertEqual(metrics["tasks_per_kloc"], 0.0)
        self.assertIn("executed tasks", metrics["tasks_per_kloc_reason"])

    def test_set_executed_tasks_accepts_ledger_counts(self):
        """The LED wiring point records executed counts per stage directly."""
        tracker = CostTracker()
        tracker.record_task("hunt")
        tracker.record_task("verify")
        tracker.record_task("report")
        tracker.set_executed_tasks({"hunt": 1, "verify": 1, "report": 1})
        metrics = tracker.compute_metrics(1000, 1)
        self.assertEqual(metrics["total_executed"], 3)
        self.assertEqual(metrics["rates_denominator"], "executed")
        self.assertEqual(metrics["tasks_per_kloc"], 3.0)

    def test_cache_and_protocol_overhead_unavailable_by_default(self):
        metrics = CostTracker().compute_metrics(1000, 1)
        self.assertEqual(metrics["cache_hits"]["availability"], "unavailable")
        self.assertIsNone(metrics["cache_hits"]["value"])
        self.assertTrue(metrics["cache_hits"]["reason"])
        self.assertEqual(metrics["protocol_overhead"]["availability"], "unavailable")
        self.assertIsNone(metrics["protocol_overhead"]["value"])

    def test_cache_and_protocol_overhead_when_supplied(self):
        tracker = CostTracker()
        tracker.set_cache_hits(12)
        tracker.set_protocol_overhead(4)
        metrics = tracker.compute_metrics(1000, 1)
        self.assertEqual(metrics["cache_hits"]["value"], 12)
        self.assertIsNone(metrics["cache_hits"]["reason"])
        self.assertEqual(metrics["protocol_overhead"]["value"], 4)

    def test_retries_from_caller_override_observed(self):
        tracker = CostTracker()
        tracker.record_task("hunt", is_retry=True)  # observed retry = 1
        tracker.set_retries(7, source="host")
        metrics = tracker.compute_metrics(1000, 1)
        self.assertEqual(metrics["retries"], 7)
        self.assertEqual(metrics["retries_source"], "host")

    def test_retries_observed_when_no_caller_override(self):
        tracker = CostTracker()
        tracker.record_task("hunt", is_retry=True)
        metrics = tracker.compute_metrics(1000, 1)
        self.assertEqual(metrics["retries"], 1)
        self.assertEqual(metrics["retries_source"], "observed")


class TestCoverageUnknown(unittest.TestCase):
    """DSR-034: no intervals -> explicit unknown flag, not silent zeros."""

    def test_empty_manifest_flags_unknown(self):
        summary = CoverageCalculator([]).get_summary()
        self.assertTrue(summary["unknown"])
        self.assertTrue(summary["unknown_reason"])
        # Backward-compatible keys still present.
        self.assertIn("total_files", summary)
        self.assertIn("dimension_percentages", summary)
        self.assertIn("file_breakdown", summary)

    def test_zero_line_manifest_flags_unknown(self):
        summary = CoverageCalculator([{"path": "empty.py", "language": "python", "line_count": 0}]).get_summary()
        self.assertTrue(summary["unknown"])
        self.assertIn("zero", summary["unknown_reason"])

    def test_manifest_with_lines_is_known(self):
        summary = CoverageCalculator([{"path": "a.py", "language": "python", "line_count": 10}]).get_summary()
        self.assertFalse(summary["unknown"])
        self.assertNotIn("unknown_reason", summary)
        self.assertEqual(summary["dimension_covered_lines"]["inventoried"], 10)


class TestV21ReportingContracts(ReportingTestBase):
    """SWR21-023 / SWR21-024: pure coverage(), dual-layer SecretMasker, cost 6.10, stage_and_publish."""

    def test_unknown_percentages_render_unknown_not_none(self):
        """Regression (2026-12-11 external review): a None percentage (missing
        observed_read telemetry or empty plan scope) rendered as "None%" in
        COVERAGE.md -- claiming a measurement that was never taken."""
        self.generate(generator=self.make_generator(language="en"))
        coverage_md = self.read("report/COVERAGE.md")
        self.assertNotIn("None%", coverage_md)

    def test_pure_coverage_union_dual_denominators_gaps_unknown_and_components(self):
        from auditkit.reporting.coverage import coverage

        manifest = [
            {"path": "svc-a/auth.py", "language": "python", "line_count": 120, "component": "svc-a"},
            {"path": "svc-b/upload.py", "language": "python", "line_count": 80, "component": "svc-b", "in_plan_scope": False},
        ]
        intervals = [
            {"path": "svc-a/auth.py", "dimension": "signal_scanned", "start_line": 1, "end_line": 120},
            # Two overlapping chunks with 40-line overlap + duplicate read
            {"path": "svc-a/auth.py", "dimension": "context_supplied", "start_line": 1, "end_line": 70},
            {"path": "svc-a/auth.py", "dimension": "context_supplied", "start_line": 31, "end_line": 100},
            {"path": "svc-a/auth.py", "dimension": "verified_anchor", "start_line": 10, "end_line": 25},
        ]
        rep = coverage(
            manifest,
            intervals,
            plan_scoped_paths=["svc-a/auth.py"],
            gaps=[{"path": "svc-a/auth.py", "start_line": 91, "end_line": 100}],
        )
        self.assertEqual(rep["denominators"], {"snapshot_total": 200, "plan_scoped_total": 120})
        # 100 union lines minus 10 skipped lines = 90
        self.assertEqual(rep["dimension_covered_lines"]["context_supplied"], 90)
        # Missing observed_read stays unknown (None percentage / 'unknown' value), never inflated
        self.assertTrue(rep["dimension_unknown"]["observed_read"])
        self.assertEqual(rep["dimension_values"]["observed_read"], "unknown")
        self.assertIsNone(rep["dimension_percentages"]["observed_read"])
        self.assertEqual(rep["dimension_covered_lines"]["verified_anchor"], 16)
        self.assertEqual(len(rep["component_breakdown"]), 2)

        # Unmarked manifest items (no in_plan_scope key) must still respect plan_scoped_paths.
        rep2 = coverage(
            [
                {"path": "a.py", "language": "python", "line_count": 50},
                {"path": "b.py", "language": "python", "line_count": 70},
            ],
            [],
            plan_scoped_paths=["a.py"],
        )
        self.assertEqual(rep2["denominators"], {"snapshot_total": 120, "plan_scoped_total": 50})

    def test_dual_layer_secret_masker_b1_preserves_paths_and_b2_filters_private_tokens(self):
        from auditkit.reporting.secret_masker import SecretMasker

        masker = SecretMasker()
        raw_b1 = "File: src/auth/token_service.py:12 Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.abcdef123456"
        clean_b1 = masker.sanitize_layer_b1(raw_b1)
        self.assertIn("src/auth/token_service.py:12", clean_b1)
        self.assertNotIn("eyJhbGci", clean_b1)

        b2 = masker.sanitize_layer_b2(
            {
                "run_id": "run-00000001",
                "tags": ["auth", "token", "sql", "upload", "AcmeBillingHandler", "custom_private_module_name"],
                "path_leak": "/home/user/targets/acme/service.py",
                "url_leak": "https://internal.acme.example/api",
                "email_leak": "ops@acme.example",
                "free_text": "This is a long prose description explaining the proprietary deployment setup",
            },
            forbidden_identifiers=["SecretCorp"],
        )
        self.assertTrue(b2["export_locked"])
        dumped = json.dumps(b2)
        for keep in ("auth", "token", "sql", "upload"):
            self.assertIn(keep, dumped)
        for blocked in ("AcmeBillingHandler", "custom_private_module_name", "/home/user", "internal.acme.example", "ops@acme.example", "proprietary deployment"):
            self.assertNotIn(blocked, dumped)

    def test_cost_tracker_compute_metrics_exposes_six_ten_metrics_after_dead_return_fix(self):
        tracker = CostTracker()
        tracker.record_task("hunt")
        tracker.set_executed_tasks({"hunt": 1})
        metrics = tracker.compute_metrics(1000, 1)
        self.assertIn("six_ten_metrics", metrics)
        self.assertEqual(metrics["six_ten_metrics"]["hunt_share_of_executed"]["value"], 1.0)
        self.assertEqual(metrics["six_ten_metrics"]["usage_task_coverage_ratio"]["status"], "unknown")
        self.assertIsNone(metrics["six_ten_metrics"]["usage_task_coverage_ratio"]["value"])

    def test_stage_and_publish_dashboard_offload_exports_and_salvaged_lock(self):
        from auditkit.reporting.generator import Generator
        from auditkit.contracts.gates import GateEngine

        gen = Generator(self.run_id, "snp-01", "complete", self.art_mgr, report_language="zh")
        findings = sample_findings()
        findings[0]["parse_fidelity"] = "ast_exact"
        findings[0]["steps"] = [
            {"path": "upload.py", "line": i, "role": "hop", "note": f"step trace payload {'x' * 200}"}
            for i in range(1, 150)
        ]

        gctx = {
            "total_units": 2,
            "completed_units": 2,
            "all_tasks_settled": True,
            "inflight_count": 0,
            "snapshot_verified": True,
            "snapshot_hash": "a" * 64,
            "target_terminal": "complete",
            "ledger_reconciled": True,
            "analysis_gaps_count": 0,
            "report_findings_count": 1,
            "db_findings_count": 1,
            "total_verify_tasks": 1,
            "verified_done": 1,
            "revision": 1,
            "db_revision": 1,
            "db_generation_id": "gen-00000001",
            "generation_id": "gen-00000001",
        }
        res = gen.stage_and_publish(
            1,
            generation_id="gen-00000001",
            findings=findings,
            coverage_summary=sample_coverage_summary(),
            cost_metrics=sample_cost_metrics(),
            events=[],
            gate_engine=GateEngine(),
            gate_context=gctx,
            inline_body_max_bytes=1024,
        )
        self.assertEqual(res["generation_id"], "gen-00000001")
        portable_file = Path(self.temp_dir) / "skill-review" / "portable.json"
        self.assertTrue(portable_file.is_file())
        self.assertTrue(json.loads(portable_file.read_text(encoding="utf-8"))["export_locked"])
        self.assertTrue((Path(self.temp_dir) / "report" / "details" / "F-001.md").is_file())

        # G3 failure on next generation must abort WITHOUT overwriting existing generation
        bad_gctx = dict(gctx)
        bad_gctx["db_revision"] = 999
        with self.assertRaises(StorageError):
            gen.stage_and_publish(
                2,
                generation_id="gen-00000002",
                findings=findings,
                coverage_summary=sample_coverage_summary(),
                cost_metrics=sample_cost_metrics(),
                events=[],
                gate_engine=GateEngine(),
                gate_context=bad_gctx,
            )
        self.assertIn("gen-00000001", self.read("report/REPORT.md"))
        self.assertNotIn("gen-00000002", self.read("report/REPORT.md"))

        report_md = self.read("report/REPORT.md")
        self.assertIn("ast_exact", report_md)
        self.assertIn("P0=1", report_md)
        self.assertIn("details/F-001.md", report_md)

        # SDR21-005: G4 inputs are no longer hardcoded — caller's revision
        # inconsistency and a B1 secret literal both block publication.
        stale_gctx = dict(
            gctx, revision_consistent=False, generation_id="gen-00000003", db_generation_id="gen-00000003"
        )
        with self.assertRaisesRegex(StorageError, "G3=None; G4=Revision/artifact mismatch"):
            gen.stage_and_publish(
                3,
                generation_id="gen-00000003",
                findings=findings,
                coverage_summary=sample_coverage_summary(),
                cost_metrics=sample_cost_metrics(),
                events=[],
                gate_engine=GateEngine(),
                gate_context=stale_gctx,
            )
        self.assertNotIn("gen-00000003", self.read("report/REPORT.md"))
        secret = "AKIA" + "IOSFODNN7EXAMPLE"
        self.assertFalse(gen._layer_b1_clean([("report_json", "report/findings.json", False, secret.encode())]))
        self.assertTrue(gen._layer_b1_clean([("portable", "skill-review/portable.json", False, secret.encode())]))

        # JSON keys and enums remain English even when report_language == 'zh'
        findings_disk = json.loads(self.read("report/findings.json"))
        self.assertEqual(findings_disk[0]["verdict"], "confirmed")
        self.assertEqual(findings_disk[0]["evidence_level"], "E2")

        # Salvaged run forbidden from complete; allowed as incomplete with warning banner
        gen_salv_bad = Generator(self.run_id, "snp-01", "complete", self.art_mgr)
        with self.assertRaises(InvalidInputError):
            gen_salv_bad.stage_and_publish(2, findings=findings, salvaged_from_corrupt=True)

        gen_salv_ok = Generator(self.run_id, "snp-01", "salvaged_from_corrupt", self.art_mgr)
        gen_salv_ok.stage_and_publish(2, findings=findings, salvaged_from_corrupt=True)
        self.assertIn("SALVAGED FROM CORRUPT LEDGER", self.read("report/REPORT.md"))

    def test_finding_card_layout_provenance_and_main_report_budget(self):
        """SDR21-036: the fixed card ends with provenance, factors follow the
        verdict, whole cards beyond the REPORT.md budget move to
        report/details/<fid>.md, and first-screen denominators name their unit."""
        gen = self.make_generator()
        findings = []
        for i in range(1, 4):
            f = json.loads(json.dumps(sample_findings()[0]))
            f["finding_id"] = f"F-00{i}"
            f["provenance"] = {"hunt_tasks": [f"HT-{i}"], "verify_tasks": [f"VT-{i}"]}
            findings.append(f)

        md, off = gen._render_main_report_with_offload(
            findings, sample_coverage_summary(), "gen-1", main_report_max_bytes=0
        )
        self.assertEqual(off, [])
        self.assertIn("**Coverage Breakdown** (lines): snapshot_total=", md)
        card = md[md.index("### F-001"):md.index("### F-002")]
        markers = (
            "**Verdict**", "**Impact**", "**Exploitability**", "**Source**", "**Sink**",
            "**Guards**", "**Attack Preconditions**", "**Remediation**",
            "**Provenance**: hunt_tasks=`HT-1`; verify_tasks=`VT-1`",
        )
        positions = [card.index(m) for m in markers]
        self.assertEqual(positions, sorted(positions))

        # B3 hard-cap semantics: the budget bounds the FULL document — head,
        # ONE inline card, the limitations tail, and slack. (The old
        # prefix-only budget now correctly offloads every card.)
        card1_text = md[md.index("### F-001"):md.index("### F-002")]
        tail = md[md.index("## 3. Limitations"):]
        budget = (
            len(md[:md.index("### F-001")].encode("utf-8"))
            + len(card1_text.encode("utf-8"))
            + len(tail.encode("utf-8"))
            + 320  # pointer-note line + one pointer row per offloaded card
        )
        md_b, off_b = gen._render_main_report_with_offload(
            findings, sample_coverage_summary(), "gen-1", main_report_max_bytes=budget
        )
        self.assertIn("hunt_tasks=`HT-1`", md_b)
        self.assertEqual([p for p, _ in off_b], ["report/details/F-002.md", "report/details/F-003.md"])
        self.assertNotIn("HT-2", md_b)
        self.assertIn("- [F-002](details/F-002.md) [P0]", md_b)
        self.assertIn("- [F-003](details/F-003.md) [P0]", md_b)
        detail = dict(off_b)["report/details/F-002.md"]
        self.assertIn("hunt_tasks=`HT-2`", detail)
        self.assertIn("**Remediation**", detail)
        for i in range(1, 4):
            self.assertIn(f"| F-00{i} | **P0** |", md_b)
        self.assertLessEqual(len(md_b.encode("utf-8")), budget)

    @staticmethod
    def _assert_every_finding_accounted(test, md, off, findings):
        """2026-12-12 review P0 acceptance: byte counts alone can be satisfied
        by corruption. EVERY finding must end up with a complete body — an
        inline card or its own ``details/<fid>.md`` attachment — plus a valid
        index entry (inline summary row or a row in the paged table)."""
        att = dict(off).get("report/details/findings-table.md", "")
        for f in findings:
            fid = str(f.get("finding_id"))
            has_body = (
                f"### {fid}" in md
                or any(p.endswith(f"/{fid}.md") for p, _ in off)
            )
            has_index = f"| {fid} |" in md or f"| {fid} |" in att
            test.assertTrue(
                has_body,
                f"{fid} lost its body (no inline card, no own attachment)",
            )
            test.assertTrue(
                has_index,
                f"{fid} lost its index entry (not in inline table nor paged attachment)",
            )

    def test_main_report_hard_budget_pages_summary_table(self):
        """B3 (2026-12-12 review): the FINAL UTF-8 length — pointers and
        limitations tail included — honours the hard budget; overflow pages
        the summary table to report/details/findings-table.md with a pointer,
        keeping at least one priority row and the first screen inline. The
        pre-fix loop reused stale list indices across rebuilds and DELETED
        card bodies, which made the old byte-only assertion pass on a
        corrupted document — so this test now also asserts per-finding
        completeness, not just the byte total."""
        gen = self.make_generator()
        findings = []
        for i in range(1, 13):
            f = json.loads(json.dumps(sample_findings()[0]))
            f["finding_id"] = f"F-{i:03d}"
            f["title"] = f"Finding number {i} with a fairly long descriptive title"
            findings.append(f)
        tiny = 2600
        md, off = gen._render_main_report_with_offload(
            findings, sample_coverage_summary(), "gen-9", main_report_max_bytes=tiny
        )
        self._assert_every_finding_accounted(self, md, off, findings)
        # With this fixture the minimal honest document (head + first screen,
        # one table row, pointer, limitations tail) exceeds 2600 bytes, so the
        # designed overshoot disclosure fires instead of silent violation.
        self.assertIn("[budget-overshoot]", md)
        paged = [content for path, content in off if path == "report/details/findings-table.md"]
        self.assertTrue(paged, "overflowing table rows must page to the attachment")
        self.assertIn("details/findings-table.md", md)
        # Minimal document keeps exactly ONE row inline; the rest paged in order.
        self.assertEqual(sum(1 for ln in md.split("\n") if ln.startswith("| F-")), 1)
        self.assertIn("| F-012 | **P0** |", paged[0])

    def test_main_report_paging_multiround_preserves_every_finding(self):
        """2026-12-12 review P0: multiple paging rounds each COMPOSE the
        document from frozen head/table/tail regions. The pre-fix loop
        assigned back into the same list with stale indices, so every round
        after the first ate card bodies from a shifted region (on a
        1000-finding sample, 26 findings vanished entirely — including the
        top-priority rows). This budget forces 8 rebuild rounds with no
        overshoot, and every finding must survive with body + index."""
        gen = self.make_generator()
        findings = []
        for i in range(1, 13):
            f = json.loads(json.dumps(sample_findings()[0]))
            f["finding_id"] = f"F-{i:03d}"
            f["title"] = f"Finding number {i} with a fairly long descriptive title"
            findings.append(f)
        budget = 3300  # fits after moving 8 rows (4 inline) — no overshoot
        md, off = gen._render_main_report_with_offload(
            findings, sample_coverage_summary(), "gen-9", main_report_max_bytes=budget
        )
        self.assertLessEqual(len(md.encode("utf-8")), budget)
        self.assertNotIn("[budget-overshoot]", md)
        paged = dict(off)["report/details/findings-table.md"]
        inline_rows = sum(1 for ln in md.split("\n") if ln.startswith("| F-"))
        att_rows = sum(1 for ln in paged.split("\n") if ln.startswith("| F-"))
        self.assertEqual(inline_rows + att_rows, 12)
        # Inline keeps the PRIORITY PREFIX; attachment holds the ordered tail.
        self.assertIn("| F-001 | **P0** |", md)
        self.assertNotIn("| F-012 | **P0** |", md)
        self.assertIn("| F-012 | **P0** |", paged)
        # First screen and limitations tail survived every rebuild round.
        self.assertIn("**Coverage Breakdown** (lines): snapshot_total=", md)
        self.assertIn("## 3. Limitations", md)
        self._assert_every_finding_accounted(self, md, off, findings)

    def test_first_screen_terminal_gap_list_split_from_trail(self):
        """SDR21-036 (2026-12-12 review): the first screen presents the REAL
        terminal gap list (`coverage_holes`) split from the historical
        accounting trail count, with an explicit empty state — silence would
        read as 'checked, nothing missing'."""
        gen = self.make_generator()
        cov = sample_coverage_summary()
        cov["coverage_holes"] = [
            {"task_id": "unit-a", "gap_kind": "unmet_context",
             "reason": "planned audit ranges lack context_supplied coverage: a.py:1-10"},
            {"task_id": "task-xyz", "gap_kind": "packet_overflow",
             "reason": "continuation depth cap reached; remaining ranges stay uncovered"},
        ]
        cov["coverage_gaps_total"] = 7
        md, _ = gen._render_main_report_with_offload(
            json.loads(json.dumps(sample_findings())), cov, "gen-5", main_report_max_bytes=0
        )
        self.assertIn("**Terminal Coverage Gaps**: 2 | accounting-trail entries: 7", md)
        self.assertIn("`unit-a`", md)
        self.assertIn("`task-xyz`", md)
        self.assertIn("COVERAGE.md", md)
        # Empty state is explicit, never omitted.
        cov_empty = sample_coverage_summary()
        cov_empty["coverage_holes"] = []
        cov_empty["coverage_gaps_total"] = 3
        md2, _ = gen._render_main_report_with_offload(
            json.loads(json.dumps(sample_findings())), cov_empty, "gen-6", main_report_max_bytes=0
        )
        self.assertIn("**Terminal Coverage Gaps**: 0 | accounting-trail entries: 3", md2)
        self.assertIn("none disclosed", md2)



class TestTokenSubtotalDisclosure(unittest.TestCase):
    """2026-12-12 review: an 'exact' token sum over PARTIAL attempt telemetry
    is a known SUBTOTAL — availability must downgrade and disclose the basis
    (2 attempts, 1 with usage must never read as an exact total)."""

    def test_partial_usage_coverage_downgrades_exact_to_subtotal(self):
        tracker = CostTracker()
        tracker.set_tokens(120, source="exact")
        tracker.set_usage_coverage(1, 2)
        out = tracker.compute_metrics(1000, 3)
        self.assertEqual(out["token_availability"], "subtotal")
        self.assertIn("1/2", out["token_basis_reason"])
        self.assertIn("unmeasured", out["token_basis_reason"])

    def test_full_or_unknown_coverage_stays_exact(self):
        full = CostTracker()
        full.set_tokens(120, source="exact")
        full.set_usage_coverage(2, 2)
        self.assertEqual(full.compute_metrics(1000, 3)["token_availability"], "exact")
        unknown = CostTracker()
        unknown.set_tokens(120, source="exact")
        self.assertIsNone(unknown.compute_metrics(1000, 3)["token_basis_reason"])
        self.assertEqual(unknown.compute_metrics(1000, 3)["token_availability"], "exact")


class TestRetryQuarantineLossMetrics(unittest.TestCase):
    """SDR21-038: redo rate + retry/quarantine loss accounting (computed/unknown-honest)."""

    def test_redo_rate_computed_and_loss_line_present(self):
        tracker = CostTracker()
        tracker.set_loss_stats({
            "executed_tasks": 100, "retried_tasks": 5,
            "redo_tasks": 2, "quarantined_tasks": 1,
        })
        out = tracker.compute_metrics(1000, 3)
        self.assertEqual(out["six_ten_metrics"]["redo_rate"]["value"], 0.02)
        self.assertEqual(out["six_ten_metrics"]["redo_rate"]["status"], "computed")
        loss = out["retry_quarantine_loss"]
        self.assertEqual(loss["status"], "computed")
        self.assertEqual(loss["retried_tasks"], 5)
        self.assertEqual(loss["quarantined_tasks"], 1)

    def test_redo_rate_unknown_without_ledger_stats(self):
        tracker = CostTracker()
        out = tracker.compute_metrics(1000, 3)
        self.assertIsNone(out["six_ten_metrics"]["redo_rate"]["value"])
        self.assertEqual(out["six_ten_metrics"]["redo_rate"]["status"], "unknown")
        self.assertIn("reason", out["retry_quarantine_loss"])

    def test_redo_rate_unknown_when_zero_executed(self):
        tracker = CostTracker()
        tracker.set_loss_stats({"executed_tasks": 0, "retried_tasks": 0, "redo_tasks": 0, "quarantined_tasks": 0})
        out = tracker.compute_metrics(0, 0)
        self.assertIsNone(out["six_ten_metrics"]["redo_rate"]["value"])



if __name__ == "__main__":
    unittest.main()


class TestTargetIdentityGateWiring(unittest.TestCase):
    """G4 Layer-B2 forbidden-name wiring: target-identity tokens derived from
    the run `config.json` are enforced on the staged `portable.json`
    (SDR21-005 zero-private-names gate verification)."""

    def test_target_tokens_derivation_and_enforcement(self):
        from auditkit.app.service import AuditService
        from auditkit.reporting.secret_masker import SecretMasker

        tmp = Path(tempfile.mkdtemp(prefix="b2-identity-"))
        try:
            (tmp / "config.json").write_text(
                json.dumps({"target": "/workspaces/acme-webtools"}), encoding="utf-8"
            )
            tokens = AuditService._target_identity_tokens(tmp)
            self.assertEqual(tokens, ("acme-webtools",))

            # Compound parts are deliberately NOT derived: a target named
            # `src_unverified` must not forbid the audit verdict word `unverified`.
            (tmp / "config.json").write_text(
                json.dumps({"target": "/workspaces/src_unverified"}), encoding="utf-8"
            )
            self.assertEqual(AuditService._target_identity_tokens(tmp), ("src_unverified",))

            ok, errs = SecretMasker.check_layer_b2_clean(
                {"summary": "built by acme-webtools CI"}, forbidden_identifiers=list(tokens)
            )
            self.assertFalse(ok)
            self.assertTrue(any("acme-webtools" in e for e in errs))

            clean_ok, clean_errs = SecretMasker.check_layer_b2_clean(
                {"summary": "no identity here"}, forbidden_identifiers=list(tokens)
            )
            self.assertTrue(clean_ok, clean_errs)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_missing_config_yields_no_tokens(self):
        from auditkit.app.service import AuditService

        tmp = Path(tempfile.mkdtemp(prefix="b2-identity-empty-"))
        try:
            self.assertEqual(AuditService._target_identity_tokens(tmp), ())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
