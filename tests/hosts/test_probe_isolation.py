"""B2 (2026-12-12 review): concurrency-probe isolation and logical-task counters.

SWR21-026/SDR21-055 promise probes never touch production breaker counters —
the old code drove the production adapter's `_execute_once`, which incremented
`consecutive_failures` per attempt (and treated local spawn/IO errors as
"host answered"). Pinned here:

- probes run against `fork_for_probe()` clones; production counters unchanged;
- local failures are NOT proof of concurrency: baseline local failure stops
  the ladder with ceiling 0 + `baseline_failed` (caller clamps to 1);
- breaker counters count logical tasks: a timeout retried once and failed
  again adds ONE (not two); success resets both counters (SDR21-013).
"""

import json
import subprocess
import unittest
from unittest import mock

from auditkit.contracts.errors import HostFailureError
from auditkit.hosts.claude_adapter import ClaudeDriverAdapter
from auditkit.hosts.codex_adapter import CodexDriverAdapter
from auditkit.hosts.concurrency_probe import probe_concurrency_limit


def _fake_proc(stdout_text="", returncode=0, communicate_exc=None):
    proc = mock.Mock()
    if communicate_exc is not None:
        proc.communicate.side_effect = communicate_exc
    else:
        proc.communicate.return_value = (stdout_text, "")
    proc.returncode = returncode
    proc.pid = 4242
    return proc


def _ok_stdout():
    # JSONL event stream + final result line — the shape `codex exec --json`
    # produces (mirrors test_v21_fixes_regression).
    return "\n".join([
        json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 2}}),
        json.dumps({"result": json.dumps({"ok": True})}),
    ]) + "\n"


class TestProbeIsolation(unittest.TestCase):

    def test_probe_never_mutates_production_counters(self):
        adapter = CodexDriverAdapter(use_json_events=True)
        fake = _fake_proc(stdout_text=_ok_stdout())
        with mock.patch("subprocess.Popen", return_value=fake):
            summary = probe_concurrency_limit(adapter, requested_cap=2)
        self.assertEqual(adapter.consecutive_failures, 0)
        self.assertEqual(adapter.consecutive_timeouts, 0)
        self.assertGreaterEqual(int(summary.get("ceiling") or 0), 1)

    def test_local_errors_do_not_prove_concurrency(self):
        adapter = CodexDriverAdapter(use_json_events=True)
        with mock.patch("subprocess.Popen", side_effect=OSError("spawn denied")):
            summary = probe_concurrency_limit(adapter, requested_cap=8)
        self.assertEqual(
            summary.get("stop_reason"), "baseline_failed",
            "a baseline that cannot run locally must not certify any concurrency",
        )
        self.assertEqual(int(summary.get("ceiling") or 0), 0)
        self.assertEqual(adapter.consecutive_failures, 0)

    def test_local_failure_at_higher_level_keeps_last_successful_ceiling(self):
        """2026-12-12 review: EVERY level's ok is checked. The pre-fix ladder
        read only LIMIT kinds, so "1 ok, 2/4/8 all local-fail" escalated
        straight through to ceiling 8 (requested_reached) — local failure
        proved nothing about those levels. Ceiling must stay at the last
        fully successful level with `local_failure:<kinds>` disclosed."""
        outcomes = {1: None, 2: OSError("spawn denied"), 4: OSError("spawn denied"),
                    8: OSError("spawn denied")}

        def run_level_fn(n):
            exc = outcomes[n]
            if exc is None:
                return {"n": n, "ok": True, "kinds": ["success"], "latency_median": 0.01}
            return {"n": n, "ok": False, "kinds": ["error"] * n, "latency_median": 0.01}

        summary = probe_concurrency_limit(
            adapter=object(), requested_cap=8, run_level_fn=run_level_fn
        )
        self.assertEqual(int(summary["ceiling"]), 1,
                         "ceiling stays at the last fully successful level")
        self.assertTrue(summary["stop_reason"].startswith("local_failure:"))
        self.assertIn("error", summary["stop_reason"])
        self.assertEqual(int(summary["effective"]), 1)

    def test_successful_higher_levels_still_escalate_past_local_failure(self):
        """A local failure only stops escalation when it happens: a level
        that succeeds keeps raising the ceiling."""
        def run_level_fn(n):
            ok = n <= 4
            return {
                "n": n, "ok": ok,
                "kinds": ["success"] * n if ok else ["error"] * n,
                "latency_median": 0.01,
            }

        summary = probe_concurrency_limit(
            adapter=object(), requested_cap=8, run_level_fn=run_level_fn
        )
        self.assertEqual(int(summary["ceiling"]), 4)
        self.assertTrue(summary["stop_reason"].startswith("local_failure:"))

    def test_baseline_failed_probe_cache_expires_quickly(self):
        """RUN-LESSONS M2: a baseline-failed probe verdict is honest but its
        evidence (one transient local outage) must not pin the NEXT driver
        start at the conservative floor for the full hour -- the cache entry
        expires on a short TTL so the next start re-probes. A normal summary
        keeps the full TTL."""
        import json as _json
        import os
        import tempfile
        import time
        from pathlib import Path as _Path
        from auditkit.app.service import AuditService

        tmp = _Path(tempfile.mkdtemp(prefix="probe-ttl-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        probes = tmp / "probes"
        probes.mkdir()

        def _write(stop_reason):
            (probes / "concurrency.json").write_text(
                _json.dumps({"ceiling": 0 if stop_reason == "baseline_failed" else 8,
                             "stop_reason": stop_reason}),
                encoding="utf-8",
            )

        def _age(seconds):
            st = (probes / "concurrency.json").stat()
            os.utime(probes / "concurrency.json", (time.time() - seconds, time.time() - seconds))

        # Baseline-failed: fresh -> cached; aged past the short TTL -> re-probe.
        _write("baseline_failed")
        self.assertIsNotNone(AuditService._load_concurrency_probe(tmp))
        _age(700)
        self.assertIsNone(
            AuditService._load_concurrency_probe(tmp),
            "baseline_failed cache must expire on the short TTL (700s > 600s)",
        )
        _age(300)
        self.assertIsNotNone(AuditService._load_concurrency_probe(tmp))

        # Normal success keeps the full 3600s TTL at the same age.
        _write("requested_reached")
        _age(700)
        self.assertIsNotNone(AuditService._load_concurrency_probe(tmp))

    def test_fork_for_probe_is_fresh_instance(self):
        adapter = ClaudeDriverAdapter(max_retries=5, timeout_seconds=99)
        clone = adapter.fork_for_probe()
        self.assertIsNot(clone, adapter)
        self.assertEqual(clone.max_retries, 5)
        self.assertEqual(clone.timeout_seconds, 99)
        self.assertEqual(clone.consecutive_failures, 0)


class TestLogicalTaskCounters(unittest.TestCase):

    def test_timeout_retried_once_counts_one(self):
        adapter = ClaudeDriverAdapter()
        with mock.patch("subprocess.Popen", return_value=_fake_proc(communicate_exc=subprocess.TimeoutExpired(cmd="claude", timeout=2))), \
             mock.patch.object(ClaudeDriverAdapter, "_kill_process_group", return_value=True):
            with self.assertRaises(HostFailureError):
                adapter.execute_worker("prompt", timeout=2, attempt_id="att-t")
        self.assertEqual(
            adapter.consecutive_timeouts, 1,
            "one logical task with a timeout + failed retry = ONE timeout (was 2)",
        )
        self.assertEqual(adapter.consecutive_failures, 0)

    def test_success_resets_both_counters(self):
        adapter = CodexDriverAdapter(use_json_events=True)
        adapter.consecutive_failures = 2
        adapter.consecutive_timeouts = 1
        fake = _fake_proc(stdout_text=_ok_stdout())
        with mock.patch("subprocess.Popen", return_value=fake):
            parsed, _ = adapter.execute_worker("prompt", attempt_id="att-ok")
        self.assertEqual(parsed, {"ok": True})
        self.assertEqual(adapter.consecutive_failures, 0)
        self.assertEqual(adapter.consecutive_timeouts, 0)

    def test_non_retryable_failure_counts_one_failure(self):
        adapter = CodexDriverAdapter(use_json_events=True)
        # A single non-zero exit with a retryable=False classification path:
        # plain "other" category errors ARE retryable by default; force the
        # terminal branch via max_retries=0.
        adapter = CodexDriverAdapter(use_json_events=True, max_retries=0)
        failing = _fake_proc(stdout_text="", returncode=1)
        with mock.patch("subprocess.Popen", return_value=failing):
            with self.assertRaises(HostFailureError):
                adapter.execute_worker("prompt", attempt_id="att-f")
        self.assertEqual(adapter.consecutive_failures, 1)


if __name__ == "__main__":
    unittest.main()
