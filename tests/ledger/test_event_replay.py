"""STR21-015: event replay vs projection equality + illegal transition rejection.

SDR21-016 acceptance: "事件重放与投影视图完全一致；非法跨态迁移拦截".
The replay projection (replay_events) must agree with the physical tables;
illegal FSM transitions must raise StateError.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from auditkit.contracts.errors import StateError
from auditkit.ledger.budget import BudgetLedger
from auditkit.ledger.db import Ledger, init_database
from auditkit.ledger.event_store import EventStore
from auditkit.ledger.task_queue import TaskQueue


def _hunt_spec(unit_id: str = "u-1") -> dict:
    return {
        "schema_version": "2.1",
        "task_kind": "hunt",
        "snapshot_id": "snp-replay",
        "unit": {"unit_id": unit_id, "ranges": [{"path": "a.py", "line_start": 1, "line_end": 5}]},
    }


class TestEventReplayProjection(unittest.TestCase):

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="v21-replay-"))
        self.db_path = self.temp_dir / "events.db"
        init_database(self.db_path)
        self.ledger = Ledger(self.db_path)
        self.conn = self.ledger.conn
        self.store = EventStore(self.conn)
        self.budget = BudgetLedger(self.conn)
        self.queue = TaskQueue(self.conn)
        self.run_id = "run-replay-1"
        self.store.create_run(self.run_id, "snp-replay")
        self.store.transition_state(self.run_id, "ready", "ready")
        self.budget.init_three_buckets(self.run_id, bucket_1_hunt=4, bucket_2_verify=4, bucket_3_escalate=1)
        self.store.transition_state(self.run_id, "active", "active")

    def tearDown(self):
        self.ledger.close()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_replay_projection_matches_physical_tables(self):
        tid = self.queue.enqueue(self.run_id, "hunt:u-1", "hunt", _hunt_spec("u-1"))
        offer = self.queue.next_batch(self.run_id, 1, mode="in_session", run_dir=self.temp_dir)[0]
        result = {
            "schema_version": "2.1",
            "task_id": offer["task_id"],
            "attempt_id": offer["attempt_id"],
            "kind": "hunt",
            "cards_cited": ["other:unit-test"],
            "coverage": [],
            "records": [],
            "overflow": [],
        }
        self.queue.submit(offer["attempt_id"], json.dumps(result), mode="in_session", run_dir=self.temp_dir)
        self.store.append_event(
            self.run_id,
            "analysis_gap_recorded",
            {"gap_kind": "unexamined_categories", "reason": "replay-equality fixture"},
        )

        replay = self.store.replay_events(self.run_id)

        row = self.conn.execute(
            "SELECT state, revision FROM runs WHERE run_id = ?", (self.run_id,)
        ).fetchone()
        self.assertEqual(replay["state"], row["state"])
        self.assertEqual(replay["revision"], row["revision"])
        # Task projection agrees with the physical task table.
        trow = self.conn.execute(
            "SELECT state FROM tasks WHERE task_id = ?", (tid,)
        ).fetchone()
        self.assertEqual(replay["tasks"].get(tid, {}).get("state"), trow["state"])
        # Gap events land in the projection exactly once each.
        gap_events = [
            e for e in self.store.get_events(self.run_id)
            if e["event_type"] == "analysis_gap_recorded"
        ]
        self.assertEqual(len(replay["analysis_gaps"]), len(gap_events))

    def test_released_claim_replays_as_pending_not_ghost_claimed(self):
        """STR21-110: claim -> release (lease reclaim / pause --reclaim) must emit
        `attempt_released` so replay (and `resume --salvage`) projects the task
        back to `pending`. Without the event the task replayed as `claimed` with
        its only attempt `expired` -- a ghost in-flight task (2026-12-05 live run)."""
        tid = self.queue.enqueue(self.run_id, "hunt:u-rls", "hunt", _hunt_spec("u-rls"))
        offer = self.queue.next_batch(self.run_id, 1, mode="in_session", run_dir=self.temp_dir)[0]
        self.queue.release_claim(offer["attempt_id"], reason="lease_expired")

        trow = self.conn.execute("SELECT state FROM tasks WHERE task_id = ?", (tid,)).fetchone()
        self.assertEqual(trow["state"], "pending")

        replay = self.store.replay_events(self.run_id)
        self.assertEqual(replay["tasks"].get(tid, {}).get("state"), "pending")

        types = [e["event_type"] for e in self.store.get_events(self.run_id)]
        self.assertIn("attempt_released", types)

    def test_replay_detects_event_sequence_gap_as_corruption(self):
        # Physically delete one middle event -> revision sequence breaks;
        # replay must fail closed instead of silently projecting a lie.
        events = self.store.get_events(self.run_id)
        self.assertTrue(len(events) >= 2)
        victim = events[1]["revision"]
        self.conn.execute("DELETE FROM events WHERE run_id = ? AND revision = ?", (self.run_id, victim))
        self.conn.commit()
        with self.assertRaises(Exception):
            self.store.replay_events(self.run_id)

    def test_illegal_state_transitions_rejected(self):
        # Active runs cannot jump to terminal states, and terminal states are
        # frozen (complete -> anything is illegal).
        with self.assertRaises(StateError):
            self.store.transition_state(self.run_id, "complete", "skip verification")
        store2 = EventStore(self.conn)
        store2.transition_state(self.run_id, "paused", "test")
        with self.assertRaises(StateError):
            store2.transition_state(self.run_id, "complete", "paused cannot finalize directly")
        with self.assertRaises(StateError):
            store2.transition_state(self.run_id, "adjudicating", "adjudicate needs terminal first")


class TestExhaustiveRunStateMachine(unittest.TestCase):
    """SDR21-016: every (from, to) pair of the 11-state FSM — legal edges succeed
    and replay to the same projection; every other pair fails closed."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="v21-fsm-"))
        self.db_path = self.temp_dir / "events.db"
        init_database(self.db_path)
        self.ledger = Ledger(self.db_path)
        self.store = EventStore(self.ledger.conn)

    def tearDown(self):
        self.ledger.close()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _path_to(self, legal, target):
        from collections import deque

        prev = {"preparing": None}
        queue = deque(["preparing"])
        while queue:
            cur = queue.popleft()
            if cur == target:
                break
            for frm, to in sorted(legal):
                if frm == cur and to not in prev:
                    prev[to] = cur
                    queue.append(to)
        path = []
        node = target
        while node != "preparing":
            path.append(node)
            node = prev[node]
        return list(reversed(path))

    def test_all_pairs_legal_succeed_and_illegal_fail_closed(self):
        from auditkit.contracts.registry import get_allowed_state_transitions, load_event_registry

        states = list(load_event_registry()["allowed_states"])
        legal = get_allowed_state_transitions()
        self.assertEqual(len(states), 11)
        self.assertEqual(len(legal), 24)  # 24: +incomplete->active patch-holes edge (SDR21-057)
        checked_legal = checked_illegal = 0
        for idx_from, from_state in enumerate(states):
            for idx_to, to_state in enumerate(states):
                run_id = f"run-fsm-{idx_from:02d}-{idx_to:02d}"
                self.store.create_run(run_id, "snp-fsm")
                for step in self._path_to(legal, from_state):
                    self.store.transition_state(run_id, step, "walk")
                before = self.store.replay_events(run_id)
                self.assertEqual(before["state"], from_state)
                if (from_state, to_state) in legal:
                    self.store.transition_state(run_id, to_state, "legal edge")
                    checked_legal += 1
                else:
                    with self.assertRaises(StateError, msg=f"{from_state}->{to_state}"):
                        self.store.transition_state(run_id, to_state, "illegal edge")
                    checked_illegal += 1
                row = self.ledger.conn.execute(
                    "SELECT state, revision FROM runs WHERE run_id = ?", (run_id,)
                ).fetchone()
                replay = self.store.replay_events(run_id)
                self.assertEqual((replay["state"], replay["revision"]), (row["state"], row["revision"]))
                expected = to_state if (from_state, to_state) in legal else from_state
                self.assertEqual(row["state"], expected)
        self.assertEqual(checked_legal, 24)
        self.assertEqual(checked_illegal, 121 - 24)


class TestSalvageRebuildsBudgetsAndAttempts(unittest.TestCase):
    """STR21-116: salvage_run reconstructs budget_dimensions and attempts from events."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="v21-salvage-budget-"))
        self.db_path = self.temp_dir / "events.db"
        init_database(self.db_path)
        self.ledger = Ledger(self.db_path)
        self.conn = self.ledger.conn
        self.store = EventStore(self.conn)
        self.budget = BudgetLedger(self.conn)
        self.queue = TaskQueue(self.conn)
        self.run_id = "run-salvage-budget"
        self.store.create_run(self.run_id, "snp-sb")
        self.store.transition_state(self.run_id, "ready", "ready")
        self.budget.init_three_buckets(
            self.run_id, bucket_1_hunt=4, bucket_2_verify=3, bucket_3_escalate=2, enable_s4=True
        )
        self.store.transition_state(self.run_id, "active", "active")

    def tearDown(self):
        self.ledger.close()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_salvage_run_reconstructs_budgets_and_attempts(self):
        t1 = self.queue.enqueue(self.run_id, "hunt:u-1", "hunt", _hunt_spec("u-1"))
        t2 = self.queue.enqueue(self.run_id, "hunt:u-2", "hunt", _hunt_spec("u-2"))
        o1 = self.queue.claim(t1, mode="driver")
        o2 = self.queue.claim(t2, mode="in_session", run_dir=self.temp_dir)
        self.queue.submit(
            o1["attempt_id"],
            json.dumps({
                "schema_version": "2.1",
                "task_id": t1,
                "attempt_id": o1["attempt_id"],
                "kind": "hunt",
                "cards_cited": ["other:unit-test"],
                "coverage": [],
                "records": [],
                "overflow": [],
            }),
            mode="driver",
        )
        self.budget.top_up(self.run_id, "bucket_1_hunt", 2)
        self.store.transition_state(self.run_id, "active", "ok") if False else None
        self.store.transition_state(self.run_id, "paused", "p")
        self.store.transition_state(self.run_id, "corrupt", "corrupted projection")

        # Corrupt budget_dimensions and attempts projections while events remain intact
        self.conn.execute("DELETE FROM budget_dimensions WHERE run_id = ?", (self.run_id,))
        self.conn.execute("UPDATE attempts SET status = 'bogus' WHERE attempt_id IN (?, ?)", (o1["attempt_id"], o2["attempt_id"]))
        self.conn.commit()

        self.store.salvage_run(self.run_id)
        summary = {b["bucket_id"]: b for b in self.budget.get_summary(self.run_id)}
        self.assertEqual(summary["bucket_1_hunt"]["limit"], 6)
        self.assertEqual(summary["bucket_1_hunt"]["settled"], 1)
        self.assertEqual(summary["bucket_1_hunt"]["reserved"], 1)
        self.assertTrue(summary["bucket_3_escalate"]["metadata"].get("enable_s4"))
        self.assertEqual(summary["bucket_3_escalate"]["metadata"].get("s4_limit"), 2)
        st1 = self.conn.execute("SELECT status FROM attempts WHERE attempt_id = ?", (o1["attempt_id"],)).fetchone()["status"]
        st2 = self.conn.execute("SELECT status FROM attempts WHERE attempt_id = ?", (o2["attempt_id"],)).fetchone()["status"]
        self.assertEqual(st1, "submitted")
        self.assertEqual(st2, "claimed")


if __name__ == "__main__":
    unittest.main()


class TestSalvageReentryFromInterruptedSalvaging(unittest.TestCase):
    """An interrupted salvage (crash between `corrupt -> salvaging` and the
    projection rebuild committing) must be retryable: `salvage_run` re-enters
    via the idempotent `salvaging -> salvaging` edge instead of stranding the
    run in a state neither `resume` nor `resume --salvage` accepts."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="v21-salvage-reentry-"))
        self.db_path = self.temp_dir / "events.db"
        init_database(self.db_path)
        self.ledger = Ledger(self.db_path)
        self.conn = self.ledger.conn
        self.store = EventStore(self.conn)
        self.run_id = "run-salvage-reentry"
        self.store.create_run(self.run_id, "snap-reentry")
        self.store.transition_state(self.run_id, "ready", "ready")
        self.store.transition_state(self.run_id, "active", "active")
        self.store.transition_state(self.run_id, "paused", "paused")
        self.store.transition_state(self.run_id, "corrupt", "corrupted")

    def tearDown(self):
        self.ledger.close()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_salvage_run_reenters_from_salvaging_state(self):
        # Crash mid-salvage: the state transition committed, the rebuild did not.
        self.store.transition_state(self.run_id, "salvaging", "resume --salvage replay started")
        res = self.store.salvage_run(self.run_id)
        self.assertEqual(res["state"], "incomplete")
        row = self.conn.execute(
            "SELECT salvaged_from_corrupt FROM runs WHERE run_id = ?", (self.run_id,)
        ).fetchone()
        self.assertEqual(int(row["salvaged_from_corrupt"]), 1)

    def test_salvage_run_still_rejects_live_states(self):
        self.store.transition_state(self.run_id, "salvaging", "interrupted")
        self.store.transition_state(self.run_id, "incomplete", "done")
        with self.assertRaises(StateError):
            self.store.salvage_run(self.run_id)

    def test_salvage_run_preserves_rating_adjusted_projection(self):
        finding_doc = {
            "schema_version": "2.1",
            "finding_id": "F-ADJ-001",
            "verdict": "confirmed",
            "evidence_level": "E2",
            "fingerprint": {"algo": "sha256", "digest": "a" * 64},
            "rating": {"final_severity": "High", "final_urgency": "P1"},
        }
        self.store.append_event(
            self.run_id,
            "finding_adjudicated",
            {
                "finding_id": "F-ADJ-001",
                "verdict": "confirmed",
                "evidence_level": "E2",
                "fingerprint_digest": "a" * 64,
                "finding": finding_doc,
            },
        )
        self.store.append_event(
            self.run_id,
            "rating_adjusted",
            {
                "finding_id": "F-ADJ-001",
                "from_severity": "High",
                "to_severity": "Critical",
                "final_urgency": "P0",
                "operator": "operator",
                "reason": "verified privilege boundary",
            },
        )
        self.conn.execute("UPDATE runs SET state = 'corrupt' WHERE run_id = ?", (self.run_id,))
        self.conn.commit()
        self.store.salvage_run(self.run_id)
        row = self.conn.execute(
            "SELECT finding_json FROM findings WHERE run_id = ? AND finding_id = ?",
            (self.run_id, "F-ADJ-001"),
        ).fetchone()
        rebuilt = json.loads(row["finding_json"])
        self.assertEqual(rebuilt["rating"]["final_severity"], "Critical")
        self.assertEqual(rebuilt["rating"]["final_urgency"], "P0")
