"""A1/B1 gap-reconciliation parity and per-unit patch cap (2026-12-12 review).

A1: finalize gap accounting and patch-hole enqueue previously disagreed on
the empty-records case -- finalize SKIPPED the difference entirely when no
``context_supplied`` intervals existed (a lost coverage projection finalized
as ``complete`` with zero holes), while patch-holes treated no records as
all-missing. Both sites now share ``_plan_unit_missing_ranges``; these tests
pin the shared semantics: zero records => every audit unit missing, never
"complete".

B1: ``max_continuation_per_unit`` caps ONE unit's patch tasks. The previous
whole-run count made unit B pay for unit A's queued tasks, and the cap check
ran before idempotent dedup; these tests pin per-parent-unit accounting with
dedup-aware quota and the explicit ``enqueue_failed`` receipt.
"""

import json
import unittest
from unittest import mock

from auditkit.ledger.db import get_db_connection

from tests.e2e.test_pipeline_closure import (
    PipelineClosureBase,
    guard_record,
    hunt_result,
    usage_exact,
)


def _delete_ctx_intervals(app, run_dir, run_id, path=None):
    conn = get_db_connection(run_dir / "events.db")
    try:
        if path is None:
            conn.execute(
                "DELETE FROM coverage_intervals WHERE run_id = ? AND dimension = 'context_supplied'",
                (run_id,),
            )
        else:
            conn.execute(
                "DELETE FROM coverage_intervals WHERE run_id = ? AND dimension = 'context_supplied' AND path = ?",
                (run_id, path),
            )
        conn.commit()
    finally:
        conn.close()


class TestPlanUnitMissingRanges(unittest.TestCase):
    """Pure-function semantics of the shared A1 predicate."""

    def test_zero_records_means_all_audit_ranges_missing(self):
        from auditkit.app.service import AuditService

        units = [
            {"unit_id": "u-1", "disposition": "deep_audit", "batch_kind": "standard",
             "ranges": [{"path": "a.py", "line_start": 1, "line_end": 10}]},
            {"unit_id": "u-2", "disposition": "deep_audit", "batch_kind": "standard",
             "ranges": [{"path": "b.py", "line_start": 5, "line_end": 8}]},
        ]
        missing = AuditService._plan_unit_missing_ranges(units, {})
        self.assertEqual(set(missing), {"u-1", "u-2"})
        self.assertEqual(missing["u-1"], [{"path": "a.py", "line_start": 1, "line_end": 10}])

    def test_inventory_only_and_continuation_units_never_count(self):
        from auditkit.app.service import AuditService

        units = [
            {"unit_id": "u-inv", "disposition": "inventory_only", "batch_kind": "standard",
             "ranges": [{"path": "c.py", "line_start": 1, "line_end": 3}]},
            {"unit_id": "cont:x", "disposition": "deep_audit", "batch_kind": "continuation",
             "ranges": [{"path": "d.py", "line_start": 1, "line_end": 3}]},
        ]
        self.assertEqual(AuditService._plan_unit_missing_ranges(units, {}), {})

    def test_partial_records_yield_only_uncovered_segments(self):
        from auditkit.app.service import AuditService

        units = [
            {"unit_id": "u-1", "disposition": "deep_audit", "batch_kind": "standard",
             "ranges": [{"path": "a.py", "line_start": 1, "line_end": 10}]},
        ]
        ctx = {"a.py": [(1, 4)]}
        missing = AuditService._plan_unit_missing_ranges(units, ctx)
        self.assertEqual(missing["u-1"], [{"path": "a.py", "line_start": 5, "line_end": 10}])

    def test_fully_covered_unit_is_absent(self):
        from auditkit.app.service import AuditService

        units = [
            {"unit_id": "u-1", "disposition": "deep_audit", "batch_kind": "standard",
             "ranges": [{"path": "a.py", "line_start": 1, "line_end": 10}]},
        ]
        self.assertEqual(
            AuditService._plan_unit_missing_ranges(units, {"a.py": [(1, 10)]}), {}
        )


class TestProjectionLossNeverFinalizesComplete(PipelineClosureBase):
    """A1 counterexample: submitted work but lost coverage projection."""

    def test_finalize_with_zero_records_is_incomplete_and_patch_holes_sees_all(self):
        self.prepared_pyapp()
        self.drain_recon(guards=(guard_record(),))
        for c in self.claim_all():
            if c["kind"] == "verify":
                self._release(c)
                continue
            self.submit_claim(c, hunt_result(c, []), usage=usage_exact(c["attempt_id"], 10))
        # Simulate the projection-loss failure: every context_supplied row gone.
        _delete_ctx_intervals(self.app, self.run_dir, self.run_id)
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(
            fin["final_state"], "incomplete",
            "coverage projection loss must never finalize as complete",
        )
        # 2026-12-12 review: the terminal gap surfaces must carry the interval
        # diff -- patch-holes seeing 3 missing ranges while the finalize
        # receipt, COVERAGE.md and the first screen show an empty list is the
        # defect this pins. Same predicate everywhere (SDR21-035).
        unmet = [h for h in fin["coverage_holes"] if h.get("gap_kind") == "unmet_context"]
        self.assertTrue(unmet, "finalize receipt must merge the interval-diff holes")
        self.assertTrue(
            all(h.get("missing_ranges") for h in unmet),
            "unmet_context entries carry the missing ranges for patch-holes parity",
        )
        report_md = (self.run_dir / "report" / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("Terminal Coverage Gaps", report_md)
        self.assertIn(unmet[0]["unit_id"], report_md)
        cov_md = (self.run_dir / "report" / "COVERAGE.md").read_text(encoding="utf-8")
        self.assertIn("## Coverage holes", cov_md)
        self.assertIn(unmet[0]["unit_id"], cov_md)
        # Parity: patch-holes sees the SAME all-missing set finalize saw.
        res = self.app.resume(self.run_id, self.run_dir, patch_holes=True)
        ph = res["patch_holes"]
        self.assertGreater(ph["units_with_holes"], 0)
        self.assertGreater(ph["tasks_enqueued"], 0)
        self.assertEqual(
            ph["units_with_holes"], len(unmet),
            "patch-holes and the terminal gap list must agree on the unit count",
        )


class TestPatchCapPerUnit(PipelineClosureBase):
    """B1: per-parent-unit quota, dedup-aware, with explicit enqueue failures."""

    BIG_LINES = 8700  # 2900 blocks x 3 newlines/lines, ~90KB => estimated_tokens > 20k => own unit(s)

    def _two_unit_run(self):
        """Prepare a run with two big files whose slices go missing in rounds.

        Each big file slices into its own unit(s) (28KB > the sub-20K merge
        threshold). Round simulations leave a tiny 2-line slice missing so
        each unit packs into ONE patch batch under ``max_continuation_per_unit=1``.
        Returns (path_a, path_b) as stored in coverage_intervals."""
        import shutil as _shutil

        from tests.e2e.test_pipeline_closure import FIXTURES_APP

        target = self.temp_dir / "target-two-unit"
        _shutil.copytree(FIXTURES_APP, target)
        big = "def _pad(i):\n    return i * 2\n\n" * 2900
        assert len(big.splitlines()) == self.BIG_LINES
        (target / "big_a.py").write_text(big, encoding="utf-8")
        (target / "big_b.py").write_text(big, encoding="utf-8")
        cfg = self.make_config(
            target,
            budgets={"bucket_1_hunt": 40, "bucket_2_verify": 12, "bucket_3_escalate": 5},
        )
        cfg["max_continuation_per_unit"] = 1
        self.app.prepare(target, self.run_dir, cfg)
        self.app.activate(self.run_id, self.run_dir)
        plan = json.loads(
            (self.run_dir / "plan" / "plan.json").read_text(encoding="utf-8")
        )
        paths = sorted(set(
            str(r["path"])
            for u in plan["units"] for r in u.get("ranges") or []
            if str(r["path"]).endswith(("big_a.py", "big_b.py"))
        ))
        self.assertEqual(len(paths), 2, f"expected two disjoint big-file paths, got {paths}")
        self.drain_recon(guards=(guard_record(),))
        from tests.e2e.test_pipeline_closure import recon_result

        # Big files spawn recon continuations too: drain every remaining
        # claim by its own kind until only verification is left.
        while True:
            claims = self.app.next(self.run_id, self.run_dir, batch_size=10)
            work = [c for c in claims if c["kind"] != "verify"]
            if not work:
                for c in claims:
                    self._release(c)
                break
            for c in claims:
                if c["kind"] == "verify":
                    self._release(c)
                    continue
                result = (
                    recon_result(c, guards=(guard_record(),))
                    if c["kind"] == "recon"
                    else hunt_result(c, [])
                )
                self.submit_claim(c, result, usage=usage_exact(c["attempt_id"], 10))
        return paths[0], paths[1]

    def _leave_tiny_slice_missing(self, path, covered_from: int = 3):
        """Replace a path's full-range coverage with rows covering
        ``covered_from``..N so exactly lines 1..covered_from-1 are missing
        (one small patch batch). A different ``covered_from`` produces a
        DIFFERENT normalized missing set for the same unit."""
        conn = get_db_connection(self.run_dir / "events.db")
        try:
            row = conn.execute(
                "SELECT * FROM coverage_intervals "
                "WHERE run_id = ? AND dimension = 'context_supplied' AND path = ? LIMIT 1",
                (self.run_id, path),
            ).fetchone()
            conn.execute(
                "DELETE FROM coverage_intervals WHERE run_id = ? AND dimension = 'context_supplied' AND path = ?",
                (self.run_id, path),
            )
            conn.execute(
                "INSERT INTO coverage_intervals (run_id, snapshot_id, unit_id, path, dimension, start_line, end_line, attempt_id, source, confidence) "
                "VALUES (?, ?, ?, ?, 'context_supplied', ?, ?, ?, ?, ?)",
                (
                    self.run_id,
                    row["snapshot_id"],
                    row["unit_id"],
                    path,
                    covered_from,
                    self.BIG_LINES,
                    row["attempt_id"],
                    row["source"],
                    row["confidence"],
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def test_second_unit_not_blocked_by_first_units_tasks(self):
        path_a, path_b = self._two_unit_run()

        # Round 1: only a tiny slice of A is missing -> finalize incomplete,
        # one patch task for A's unit under its own cap of 1.
        self._leave_tiny_slice_missing(path_a)
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "incomplete")
        ph1 = self.app.resume(self.run_id, self.run_dir, patch_holes=True)["patch_holes"]
        self.assertEqual(ph1["tasks_enqueued"], 1, f"round1 receipt: {ph1}")
        self.assertEqual(ph1["skipped_budget_cap"], 0)

        # Round 2: B gets its own tiny hole. Its per-unit quota is untouched
        # by A's queued task (the old whole-run count blocked B here).
        self._leave_tiny_slice_missing(path_b)
        ph2 = self.app.resume(self.run_id, self.run_dir, patch_holes=True)["patch_holes"]
        self.assertEqual(
            ph2["tasks_enqueued"], 1,
            f"unit B must get its own quota (old whole-run count blocked it); receipt: {ph2}",
        )

        # Same-request replay: dedup first, no new tasks, no cap skips.
        ph3 = self.app.resume(self.run_id, self.run_dir, patch_holes=True)["patch_holes"]
        self.assertEqual(ph3["tasks_enqueued"], 0)
        self.assertEqual(ph3["skipped_budget_cap"], 0)

    def test_same_unit_different_missing_ranges_get_new_tasks(self):
        """2026-12-12 review: idempotency keys are CONTENT-derived. The
        ordinal key made a unit's second, DIFFERENT missing-set request
        collide with its completed first batch (``patch:<uid>:1`` existed)
        and enqueue nothing — the new hole was unreachable forever."""
        path_a, _path_b = self._two_unit_run()

        # Round 1: unit A misses lines 1-2 -> one batch (content key K1).
        self._leave_tiny_slice_missing(path_a, covered_from=3)
        ph1 = self.app.resume(self.run_id, self.run_dir, patch_holes=True)["patch_holes"]
        self.assertEqual(ph1["tasks_enqueued"], 1, f"round1 receipt: {ph1}")

        # Drain the round-1 batch to completion — the reviewer's scenario has
        # the first batch DONE when the second, different request arrives.
        while True:
            claims = self.app.next(self.run_id, self.run_dir, batch_size=10)
            work = [c for c in claims if c["kind"] != "verify"]
            if not work:
                for c in claims:
                    self._release(c)
                break
            for c in claims:
                if c["kind"] == "verify":
                    self._release(c)
                    continue
                self.submit_claim(c, hunt_result(c, []), usage=usage_exact(c["attempt_id"], 10))

        # Round 2: the unit now misses a DIFFERENT range (1-4). The old
        # ordinal key saw ``patch:<uid>:1`` already present and enqueued
        # NOTHING; the content key must treat this as a new request.
        self._leave_tiny_slice_missing(path_a, covered_from=5)
        ph2 = self.app.resume(self.run_id, self.run_dir, patch_holes=True)["patch_holes"]
        self.assertEqual(
            ph2["tasks_enqueued"], 1,
            f"a different missing set is a NEW request, not a replay; receipt: {ph2}",
        )

        # Replay of the round-2 state: same normalized ranges -> idempotent 0.
        ph3 = self.app.resume(self.run_id, self.run_dir, patch_holes=True)["patch_holes"]
        self.assertEqual(ph3["tasks_enqueued"], 0)

    def test_enqueue_failure_is_reported_not_silent(self):
        self.prepared_pyapp()
        self.drain_recon(guards=(guard_record(),))
        for c in self.claim_all():
            if c["kind"] == "verify":
                self._release(c)
                continue
            self.submit_claim(c, hunt_result(c, []), usage=usage_exact(c["attempt_id"], 10))
        _delete_ctx_intervals(self.app, self.run_dir, self.run_id)
        fin = self.app.finalize(self.run_id, self.run_dir, findings=[])
        self.assertEqual(fin["final_state"], "incomplete")
        from auditkit.ledger.task_queue import TaskQueue

        with mock.patch.object(TaskQueue, "enqueue", side_effect=RuntimeError("disk full")):
            ph = self.app.resume(self.run_id, self.run_dir, patch_holes=True)["patch_holes"]
        self.assertEqual(ph["tasks_enqueued"], 0)
        self.assertTrue(ph["enqueue_failed"], "failed enqueues must surface in the receipt")


if __name__ == "__main__":
    unittest.main()
