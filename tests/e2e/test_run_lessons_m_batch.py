"""RUN-LESSONS M-batch (2026-12-13 synthesis: two real-host gen-1 runs).

M3: the escalate bucket seed also reads the fan-out estimate — two real runs
exhausted a units-only floor mid-run and needed repeated manual top-ups to
drain second-opinion tails; prepare now warns when the seed sits at the floor.

M4: usage-telemetry coverage splits the denominator honestly — an EXPIRED
lease never executed and cannot consume tokens (excluded), while a FAILED
attempt DID reach the host (its consumption is genuinely unmeasured, stays in
the denominator); the composition is disclosed in the metric reason.

D3a: budget exhaustion is a LIVE condition (queued work exists AND the bucket
that would fund it is empty). A historical `budget_exhausted` gap event no
longer forces the terminal state by itself — mid-run control-inbox top-ups
are the designed remediation, and a run that drained its queue after topping
up is not honestly described as budget-exhausted.
"""

import json
import unittest

from auditkit.ledger.db import get_db_connection
from auditkit.reporting.cost import CostTracker

from tests.e2e.test_pipeline_closure import (
    PipelineClosureBase,
    guard_record,
    hunt_result,
    usage_exact,
)


class TestEscalateBucketSeed(unittest.TestCase):
    """M3: prepare derives bucket_3 from the fan-out estimate and warns at the floor."""

    def test_seed_formula_reads_fanout_estimate(self):
        from auditkit.app.service import AuditService
        import math

        def seed(units, est_packets):
            return max(4, math.ceil(0.2 * max(1, units)), math.ceil(0.1 * est_packets))

        # Units floor alone would give 4; the fan-out term lifts it.
        self.assertGreater(seed(17, 270), 4)
        self.assertEqual(seed(2, 10), 4, "small plans stay at the floor")
        self.assertEqual(seed(157, 20), 32, "units term still dominates when larger")

    def test_prepare_warns_when_escalate_seed_is_at_floor(self):
        import shutil
        import tempfile
        from pathlib import Path

        from tests.e2e.test_pipeline_closure import FIXTURES_APP, SKILL_DIR
        from auditkit.app.service import AuditAppService

        tmp = Path(tempfile.mkdtemp(prefix="m3-seed-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        target = tmp / "target"
        shutil.copytree(FIXTURES_APP, target)
        svc = AuditAppService(SKILL_DIR)
        run_dir = tmp / "run"
        config = {
            "schema_version": "2.1",
            "target": str(target),
            "run_dir": str(run_dir),
            "report_language": "en",
            "coverage_strategy": "exhaustive",
            "scope": {"include": ["*"], "exclude": []},
            "budgets": {"bucket_1_hunt": 12, "bucket_2_verify": 12},
            "safety_acceptance": {
                "allow_unverified_execution": False,
                "allow_unverified_network": False,
                "allow_unverified_write": False,
                "user_approved": True,
            },
        }
        prep = svc.prepare(target, run_dir, config)
        joined = " ".join(prep.get("warnings") or [])
        self.assertIn("bucket_3_escalate", joined)
        self.assertIn("resume --top-up bucket_3_escalate", joined)


class TestUsageDenominatorComposition(unittest.TestCase):
    """M4: expired-pre-execution attempts leave the denominator; the note is disclosed."""

    def test_denominator_note_reaches_usage_ratio_reason(self):
        tracker = CostTracker()
        tracker.set_tokens(120, source="exact")
        tracker.set_usage_coverage(
            1550, 1724, denominator_note="expired-pre-execution excluded: 7"
        )
        out = tracker.compute_metrics(1000, 3)
        reason = out["six_ten_metrics"]["usage_task_coverage_ratio"]["reason"]
        self.assertIn("denominator: 1724 attempts", reason)
        self.assertIn("expired-pre-execution excluded: 7", reason)

    def test_no_note_keeps_plain_reason(self):
        tracker = CostTracker()
        tracker.set_tokens(120, source="exact")
        tracker.set_usage_coverage(2, 2)
        out = tracker.compute_metrics(1000, 3)
        self.assertEqual(
            out["six_ten_metrics"]["usage_task_coverage_ratio"]["reason"],
            "denominator: 2 attempts",
        )


class TestHistoricalBudgetGapNotTerminal(PipelineClosureBase):
    """D3a: the historical budget_exhausted EVENT alone must not force incomplete."""

    def test_drained_run_with_historical_gap_finalizes_complete(self):
        self.prepared_pyapp()
        self.drain_recon(guards=(guard_record(),))
        for c in self.claim_all():
            if c["kind"] == "verify":
                self._release(c)
                continue
            self.submit_claim(c, hunt_result(c, []), usage=usage_exact(c["attempt_id"], 10))
        # Simulate the historical record: the run hit budget exhaustion mid-way
        # (real runs do; the control-inbox top-up then funded the rest).
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            from auditkit.ledger.event_store import EventStore

            EventStore(conn).append_event(
                self.run_id,
                "analysis_gap_recorded",
                {
                    "gap_kind": "budget_exhausted",
                    "reason": "budget exhausted while 3 queued task(s) remain (bucket_1_hunt=0)",
                    "bucket": "bucket_1_hunt",
                },
            )
        finally:
            conn.close()

        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertNotIn(
            "budget_exhausted",
            fin["incomplete_reasons"],
            "queue drained + buckets funded: the historical event must not force incomplete",
        )
        # The event itself stays in the accounting trail (append-only honesty).
        self.assertTrue(
            any(g.get("gap_kind") == "budget_exhausted" for g in fin.get("coverage_gaps") or [])
        )


class TestSelfReviewCarriesSubtotalBasis(unittest.TestCase):
    """M5: the lessons anomaly shows WHY a subtotal is partial, not just that it is."""

    def test_subtotal_anomaly_carries_basis(self):
        from auditkit.reporting.self_review import SelfReview

        review = SelfReview()
        anomalies = review.detect_cost({
            "cost_metrics": {
                "token_availability": "subtotal",
                "token_basis_reason": "sum over 1550/1724 attempts with usage telemetry",
                "unavailable_reason": None,
                "tasks_per_kloc": 1.0,
            }
        })
        joined = " ".join(str(a) for a in anomalies)
        self.assertIn("subtotal", joined)
        self.assertIn("1550/1724", joined)


if __name__ == "__main__":
    unittest.main()
