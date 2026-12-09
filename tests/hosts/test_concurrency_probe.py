"""Host concurrency-ceiling probe (`RUN-LESSONS sf-010` / SWR21-026 / STR21-128).

A real wave lost 42 dispatches to consecutive provider 429s at a fixed
concurrency before the breaker paused the run: the probe finds the ceiling
with trivial prompts BEFORE the dispatch loop, and the driver seeds AIMD
with a proven limit (initial = ceiling x safety, maximum = ceiling).
"""

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from auditkit.contracts.errors import HostFailureError, InvalidInputError
from auditkit.hosts.concurrency_probe import (
    FAIL_AUTH,
    FAIL_RATE,
    FAIL_TIMEOUT,
    probe_concurrency_limit,
)
from auditkit.hosts.retry import CATEGORY_RATE_LIMIT


def _level(n, ok=True, latency=0.001, kinds=None):
    return {
        "n": n,
        "ok": ok,
        "kinds": kinds if kinds is not None else ["success"] * n,
        "latency_median": latency,
    }


class TestProbeLadder(unittest.TestCase):
    def test_all_clear_reaches_cap_with_safety_factor(self):
        r = probe_concurrency_limit(
            object(), requested_cap=8,
            run_level_fn=lambda n: _level(n, ok=True),
        )
        self.assertEqual(r["ceiling"], 8)
        self.assertEqual(r["effective"], 6)  # floor(8 * 0.75)
        self.assertEqual(r["stop_reason"], "requested_reached")
        self.assertEqual([lv["n"] for lv in r["levels"]], [1, 2, 4, 8])

    def test_rate_limit_stops_escalation_and_reports_kinds(self):
        def level_fn(n):
            if n >= 4:
                return _level(n, ok=False, kinds=["success"] * (n - 2) + [FAIL_RATE] * 2)
            return _level(n, ok=True)
        r = probe_concurrency_limit(object(), requested_cap=16, run_level_fn=level_fn)
        self.assertEqual(r["ceiling"], 2)
        self.assertEqual(r["effective"], 1)
        self.assertEqual(r["stop_reason"], "limit_hit:rate")
        self.assertEqual([lv["n"] for lv in r["levels"]], [1, 2, 4])

    def test_latency_saturation_stops_without_hard_failure(self):
        def level_fn(n):
            return _level(n, ok=True, latency=1.0 if n >= 4 else 0.01)
        r = probe_concurrency_limit(
            object(), requested_cap=8, latency_ratio=3.0, run_level_fn=level_fn
        )
        self.assertEqual(r["ceiling"], 2)
        self.assertEqual(r["stop_reason"], "latency_saturation")

    def test_baseline_failure_reports_and_never_escalates(self):
        r = probe_concurrency_limit(
            object(), requested_cap=8,
            run_level_fn=lambda n: _level(n, ok=False, kinds=[FAIL_AUTH]),
        )
        self.assertEqual(r["ceiling"], 0)
        self.assertEqual(r["effective"], 1)
        self.assertEqual(r["stop_reason"], "baseline_failed")
        self.assertEqual([lv["n"] for lv in r["levels"]], [1])

    def test_tiny_ceiling_clamps_effective_to_one(self):
        def level_fn(n):
            return _level(n, ok=True) if n <= 1 else _level(n, ok=False, kinds=[FAIL_TIMEOUT])
        r = probe_concurrency_limit(object(), requested_cap=8, run_level_fn=level_fn)
        self.assertEqual(r["ceiling"], 1)
        self.assertEqual(r["effective"], 1)

    def test_invalid_arguments(self):
        with self.assertRaises(ValueError):
            probe_concurrency_limit(object(), requested_cap=0, run_level_fn=lambda n: _level(1))
        with self.assertRaises(ValueError):
            probe_concurrency_limit(
                object(), requested_cap=4, safety_factor=0, run_level_fn=lambda n: _level(1)
            )


class TestRealThreading(unittest.TestCase):
    def test_thread_pool_success_and_429_classification(self):
        class Adapter:
            _lock = threading.Lock()
            _inflight = 0

            def _execute_once(self, prompt, attempt_id, timeout):
                with self._lock:
                    self._inflight += 1
                time.sleep(0.02)
                if self._inflight >= 4:
                    with self._lock:
                        self._inflight -= 1
                    exc = HostFailureError("429 limited", retryable=True)
                    exc.category = CATEGORY_RATE_LIMIT
                    raise exc
                time.sleep(0.02)
                with self._lock:
                    self._inflight -= 1
                return {}

        r = probe_concurrency_limit(Adapter(), requested_cap=8)
        self.assertEqual(r["ceiling"], 2)
        self.assertEqual(r["effective"], 1)
        self.assertEqual(r["stop_reason"], "limit_hit:rate")


class TestServiceWiring(unittest.TestCase):
    """`--concurrency auto` seeds the AIMD controller and caches the result."""

    SERVICE = None

    @classmethod
    def setUpClass(cls):
        from auditkit.app.service import AuditService

        cls.SERVICE = AuditService

    def test_parse_concurrency_accepts_int_str_and_auto(self):
        parse = self.SERVICE._parse_concurrency
        self.assertEqual(parse("auto"), "auto")
        self.assertEqual(parse("6"), 6)
        self.assertEqual(parse(" 4 "), 4)
        self.assertEqual(parse(3), 3)
        with self.assertRaises(InvalidInputError):
            parse("junk")
        with self.assertRaises(InvalidInputError):
            parse("0")

    def test_probe_cache_roundtrip_and_ttl(self):
        with tempfile.TemporaryDirectory() as td:
            run = Path(td)
            self.assertIsNone(self.SERVICE._load_concurrency_probe(run))
            self.SERVICE._save_concurrency_probe(run, {"ceiling": 4, "effective": 3})
            self.assertEqual(self.SERVICE._load_concurrency_probe(run)["ceiling"], 4)
            # Stale cache is ignored.
            stale = run / "probes" / "concurrency.json"
            old = time.time() - 7200
            import os

            os.utime(stale, (old, old))
            self.assertIsNone(self.SERVICE._load_concurrency_probe(run, ttl_seconds=3600))


if __name__ == "__main__":
    unittest.main()
