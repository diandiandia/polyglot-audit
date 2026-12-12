"""STR21-051 / SDR21-038: protocol overhead ratio + empty receipt size metrics.

The two previously missing §1.4 SLO metrics are now computed from the ledger
(protocol framing bytes / worker tokens; largest no-findings result payload)
with honest unknown+reason fallbacks -- never fabricated zeros.
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_SCRIPTS = REPO_ROOT / "skill" / "scripts"

if str(SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS))

from auditkit.reporting.cost import CostTracker  # noqa: E402
from auditkit.app.service import AuditAppService  # noqa: E402
from auditkit.ledger.db import init_database, get_db_connection  # noqa: E402

SKILL_DIR = REPO_ROOT / "skill"


class TestS6SloGapMetrics(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s6-slo-"))
        self.run_dir = self.tmp / "run"
        (self.run_dir / "events.db").parent.mkdir(parents=True, exist_ok=True)
        init_database(self.run_dir / "events.db")
        self.conn = get_db_connection(self.run_dir / "events.db")
        from auditkit.ledger.event_store import EventStore

        self.store = EventStore(self.conn)
        self.run_id = "run-s6-slo"
        self.store.create_run(self.run_id, "snp-s6")
        self.store.transition_state(self.run_id, "ready", "ready")

    def tearDown(self):
        try:
            self.conn.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _insert_attempt(self, attempt_id, task_id, input_tokens=None, output_tokens=None):
        self.conn.execute(
            "INSERT OR IGNORE INTO tasks (task_id, run_id, task_key, kind, bucket_id, state, priority, generation, spec_digest, spec_json) "
            "VALUES (?, ?, ?, 'hunt', 'bucket_1_hunt', 'done', 1.0, 0, 'd', '{}')",
            (task_id, self.run_id, f"key-{task_id}"),
        )
        self.conn.execute(
            "INSERT INTO attempts (attempt_id, task_id, generation, mode, status, token_digest, expires_at, receipt_json) "
            "VALUES (?, ?, 1, 'driver', 'submitted', 'sha', 'driver-no-lease', NULL)",
            (attempt_id, task_id),
        )
        self.conn.execute(
            "INSERT INTO usage_records (attempt_id, run_id, dimension, availability, value, input_tokens, output_tokens, unit, source, schema_version, recorded_at) "
            "VALUES (?, ?, 'tokens', 'exact', ?, ?, ?, 'tokens', 'host', '2.1', 'now')",
            (attempt_id, self.run_id,
             (input_tokens or 0) + (output_tokens or 0), input_tokens, output_tokens),
        )
        packet = self.run_dir / "tasks" / task_id / "packet.json"
        packet.parent.mkdir(parents=True, exist_ok=True)
        packet.write_bytes(b"x" * 400)  # 100 tokens of framing
        result = self.run_dir / "tasks" / task_id / "result.json"
        result.write_bytes(json.dumps({
            "schema_version": "2.1", "task_id": task_id, "attempt_id": attempt_id,
            "kind": "hunt", "coverage": [], "records": [], "overflow": [],
        }).encode("utf-8"))
        self.conn.commit()

    def test_metrics_computed_when_usage_and_packets_exist(self):
        self._insert_attempt("att-1", "task-1", input_tokens=900, output_tokens=100)
        self._insert_attempt("att-2", "task-2", input_tokens=1900, output_tokens=100)
        tracker = CostTracker()
        AuditAppService._apply_s6_slo_gap_metrics(self.conn, self.run_dir, self.run_id, tracker)
        # protocol = 2 packets x 100 tokens = 200; worker = 3000 -> 0.0667
        self.assertIsNotNone(tracker.protocol_overhead_ratio)
        self.assertLessEqual(tracker.protocol_overhead_ratio, 0.15)
        self.assertEqual(tracker.protocol_overhead_ratio_status, "estimated")
        # Absolute protocol-overhead metric shares the same measurement
        # (bytes//4 estimate), wired 2026-12-12 -- never permanently unavailable.
        self.assertEqual(tracker.protocol_overhead, 200)
        self.assertEqual(
            tracker.compute_metrics(100, 0)["protocol_overhead"]["availability"], "estimated"
        )
        # Both results are empty-record receipts; each ~140 bytes < 1024.
        self.assertIsNotNone(tracker.empty_receipt_max_bytes)
        self.assertLessEqual(tracker.empty_receipt_max_bytes, 1024)
        six_ten = tracker._six_ten_metrics({})
        self.assertEqual(six_ten["protocol_overhead_ratio"]["status"], "estimated")
        self.assertEqual(six_ten["empty_receipt_max_bytes"]["status"], "computed")

    def test_metrics_stay_unknown_with_reason_without_usage(self):
        tracker = CostTracker()
        AuditAppService._apply_s6_slo_gap_metrics(self.conn, self.run_dir, self.run_id, tracker)
        self.assertIsNone(tracker.protocol_overhead_ratio)
        self.assertIn("unknown", tracker.protocol_overhead_ratio_status)
        self.assertIn("packet", tracker.protocol_overhead_ratio_reason)
        # Without packet+usage pairs the absolute metric stays unavailable too.
        self.assertIsNone(tracker.protocol_overhead)
        self.assertEqual(tracker.compute_metrics(100, 0)["protocol_overhead"]["availability"], "unavailable")
        self.assertIsNone(tracker.empty_receipt_max_bytes)
        self.assertIn("no empty-receipt", tracker.empty_receipt_max_bytes_reason)
        six_ten = tracker._six_ten_metrics({})
        self.assertEqual(six_ten["protocol_overhead_ratio"]["status"], "unknown")
        self.assertEqual(six_ten["empty_receipt_max_bytes"]["status"], "unknown")
        self.assertIn("reason", six_ten["protocol_overhead_ratio"])

    def test_non_empty_receipt_is_not_measured_as_empty(self):
        self._insert_attempt("att-3", "task-3", input_tokens=500, output_tokens=50)
        result = self.run_dir / "tasks" / "task-3" / "result.json"
        result.write_bytes(json.dumps({
            "schema_version": "2.1", "task_id": "task-3", "attempt_id": "att-3",
            "kind": "hunt", "coverage": [], "records": [{"candidate_id": "c-1", "issue": "x"}],
            "overflow": [],
        }).encode("utf-8"))
        tracker = CostTracker()
        AuditAppService._apply_s6_slo_gap_metrics(self.conn, self.run_dir, self.run_id, tracker)
        self.assertIsNone(tracker.empty_receipt_max_bytes)
        self.assertIn("no empty-receipt", tracker.empty_receipt_max_bytes_reason)

    def test_protocol_overhead_excludes_untrusted_code_and_accepts_total_tokens(self):
        self._insert_attempt("att-code", "task-code", input_tokens=900, output_tokens=100)
        pkt = self.run_dir / "tasks" / "task-code" / "packet.json"
        pkt.parent.mkdir(parents=True, exist_ok=True)
        # 400 bytes framing + 4000 bytes of untrusted source code: only framing counts.
        pkt.write_text(
            json.dumps({
                "prompt_text": "INSTRUCTIONS\n<untrusted_code path=\"a.py\">" + ("x" * 4000) + "</untrusted_code>",
            }),
            encoding="utf-8",
        )
        tracker = CostTracker()
        AuditAppService._apply_s6_slo_gap_metrics(self.conn, self.run_dir, self.run_id, tracker)
        self.assertIsNotNone(tracker.protocol_overhead_ratio)
        # Non-code overhead << 0.15 even when packet contains 4KB of target source code.
        self.assertLessEqual(tracker.protocol_overhead_ratio, 0.10)

        # Also verify apply_usage_records accepts `total_tokens` rows directly.
        self.conn.execute("DELETE FROM usage_records WHERE run_id = ?", (self.run_id,))
        self.conn.execute(
            "INSERT INTO usage_records (attempt_id, run_id, dimension, availability, value, unit, source, schema_version, recorded_at) "
            "VALUES ('att-code', ?, 'total_tokens', 'exact', 1234, 'tokens', 'test', '2.1', 'now')",
            (self.run_id,),
        )
        self.conn.commit()
        tracker2 = CostTracker()
        AuditAppService._apply_usage_records(self.conn, self.run_id, tracker2)
        self.assertEqual(tracker2.total_tokens, 1234)

    def test_cache_hits_aggregated_from_usage_json_and_unavailable_when_absent(self):
        self._insert_attempt("att-cache-0", "task-cache-0", input_tokens=100, output_tokens=20)
        tracker_none = CostTracker()
        AuditAppService._apply_s6_slo_gap_metrics(self.conn, self.run_dir, self.run_id, tracker_none)
        self.assertIsNone(tracker_none.cache_hits)
        self.assertEqual(tracker_none.compute_metrics(100, 0)["cache_hits"]["availability"], "unavailable")

        usage_file = self.run_dir / "tasks" / "task-cache-0" / "usage.json"
        usage_file.write_text(
            json.dumps({
                "schema_version": "2.1",
                "attempt_id": "att-cache-0",
                "dimension": "tokens",
                "availability": "exact",
                "value": 120,
                "cache_read_input_tokens": 456,
                "unit": "tokens",
                "source": "ClaudeDriverAdapter",
            }),
            encoding="utf-8",
        )
        tracker_hit = CostTracker()
        AuditAppService._apply_s6_slo_gap_metrics(self.conn, self.run_dir, self.run_id, tracker_hit)
        self.assertEqual(tracker_hit.cache_hits, 456)
        self.assertEqual(tracker_hit.compute_metrics(100, 0)["cache_hits"]["availability"], "exact")


if __name__ == "__main__":
    unittest.main()
