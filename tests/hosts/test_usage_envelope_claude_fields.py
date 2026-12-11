"""SDR21-012 closure (dev sequence item 4): host-verified cost/context/subagent
fields captured into the usage envelope.

Field names verified against a real Claude Code headless JSON envelope
(CLI 2.1.337, live probe 2026-12-10): top-level ``total_cost_usd``,
``modelUsage.{canonicalModel,contextWindow,maxOutputTokens}``, usage-block
cache counters, ``subagent_stats.{spawned,completed,failed}``. These tests
pin the honest behavior: fields appear ONLY when the host supplied them,
enriched envelopes validate against the authoritative ``worker_result``
``$defs/usage`` contract, and Codex-shaped payloads (no cost field) never
grow a cost key.
"""

import json
import unittest

from auditkit.contracts.schema_validator import load_schema, validate
from auditkit.hosts.retry import build_usage_envelope

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS_DIR = REPO_ROOT / "skill" / "schemas"

# Real-shaped (sanitized) Claude headless envelope: structure identical to the
# live probe; numbers invented.
CLAUDE_ENVELOPE = {
    "type": "result",
    "subtype": "success",
    "is_error": False,
    "result": "OK",
    "session_id": "3f2a1c",
    "total_cost_usd": 0.049664,
    "duration_api_ms": 1148,
    "num_turns": 1,
    "usage": {
        "input_tokens": 12346,
        "cache_creation_input_tokens": 512,
        "cache_read_input_tokens": 4096,
        "output_tokens": 14,
    },
    "modelUsage": {
        "claude-opus-5-5": {
            "inputTokens": 12346,
            "outputTokens": 14,
            "cacheReadInputTokens": 4096,
            "cacheCreationInputTokens": 512,
            "costUSD": 0.049664,
            "contextWindow": 1000000,
            "maxOutputTokens": 128000,
            "thinkingTokens": 0,
            "canonicalModel": "claude-opus-5-5",
            "provider": "anthropic",
        }
    },
    "subagent_stats": {
        "spawned": 2,
        "completed": 2,
        "failed": 0,
    },
}


class TestUsageEnvelopeClaudeFields(unittest.TestCase):
    def setUp(self):
        self.usage_schema = load_schema("worker_result", SCHEMAS_DIR)

    def _envelope_for(self, payload, source="ClaudeDriverAdapter"):
        return build_usage_envelope(payload, "att-1", source)

    def test_verified_fields_captured_and_schema_valid(self):
        envelope = self._envelope_for(CLAUDE_ENVELOPE)
        self.assertIsNotNone(envelope)
        self.assertEqual(envelope["availability"], "exact")
        self.assertAlmostEqual(envelope["cost_usd"], 0.049664, places=6)
        self.assertEqual(envelope["context_window_tokens"], 1000000)
        self.assertEqual(envelope["max_output_tokens"], 128000)
        self.assertEqual(envelope["model"], "claude-opus-5-5")
        self.assertEqual(envelope["cache_read_input_tokens"], 4096)
        self.assertEqual(envelope["cache_creation_input_tokens"], 512)
        self.assertEqual(envelope["subagent_spawned"], 2)
        self.assertEqual(envelope["subagent_completed"], 2)
        self.assertEqual(envelope["subagent_failed"], 0)

        worker_result = {
            "schema_version": "2.1",
            "task_id": "t-1",
            "attempt_id": "att-1",
            "kind": "hunt",
            "records": [],
            "coverage": [],
            "overflow": [],
            "cards_cited": ["other:unit-test"],
            "usage": envelope,
        }
        violations = validate(worker_result, self.usage_schema)
        self.assertEqual(violations, [], f"envelope rejected by authoritative schema: {violations}")

    def test_absent_fields_stay_absent(self):
        minimal = {
            "usage": {"input_tokens": 10, "output_tokens": 5},
        }
        envelope = self._envelope_for(minimal, source="ClaudeDriverAdapter")
        for key in (
            "cost_usd", "context_window_tokens", "max_output_tokens", "model",
            "cache_read_input_tokens", "cache_creation_input_tokens",
            "subagent_spawned", "subagent_completed", "subagent_failed",
        ):
            self.assertNotIn(key, envelope, f"{key} must not be invented when the host omits it")

    def test_codex_shaped_payload_never_grows_cost(self):
        # Codex token_usage shape: token counters only, no cost field exists.
        codex_like = {
            "token_usage": {
                "input_tokens": 800,
                "output_tokens": 120,
            },
        }
        envelope = self._envelope_for(codex_like, source="CodexDriverAdapter")
        self.assertNotIn("cost_usd", envelope)
        self.assertEqual(envelope["availability"], "exact")
        self.assertEqual(envelope["value"], 920)

    def test_declared_unavailable_stays_unavailable_without_cost(self):
        payload = {
            "usage": {"availability": "unavailable", "reason": "host declined telemetry"},
            "total_cost_usd": 0.5,
        }
        envelope = self._envelope_for(payload)
        self.assertEqual(envelope["availability"], "unavailable")
        self.assertNotIn("cost_usd", envelope, "unavailable block must not be partially enriched")


class TestAdapterWiringFullEnvelope(unittest.TestCase):
    """Regression (2026-12-11 external review): the adapter wrapped ONLY the
    usage block (``{"usage": ...}``) when calling build_usage_envelope, so the
    enrichment reading the envelope's TOP-LEVEL ``total_cost_usd`` /
    ``modelUsage`` / ``subagent_stats`` never fired in driver mode -- the
    envelope unit tests above passed because they fed the full envelope
    directly. The fake host pins the adapter wiring end to end."""

    def test_execute_worker_usage_envelope_carries_verified_fields(self):
        import shutil
        import tempfile

        from auditkit.hosts.claude_adapter import ClaudeDriverAdapter
        from tests.hosts import fake_hosts

        envelope = dict(CLAUDE_ENVELOPE)
        envelope["result"] = json.dumps({"status": "done"})
        temp_dir = tempfile.mkdtemp(prefix="adapter-envelope-")
        try:
            binary = fake_hosts.create_fake_host(
                temp_dir, "claude", headless_stdout=json.dumps(envelope)
            )
            adapter = ClaudeDriverAdapter(claude_binary=binary)
            parsed, usage = adapter.execute_worker("prompt")
            self.assertEqual(parsed.get("status"), "done")
            self.assertIsNotNone(usage)
            self.assertEqual(usage["availability"], "exact")
            self.assertAlmostEqual(usage["cost_usd"], 0.049664, places=6)
            self.assertEqual(usage["context_window_tokens"], 1000000)
            self.assertEqual(usage["max_output_tokens"], 128000)
            self.assertEqual(usage["model"], "claude-opus-5-5")
            self.assertEqual(usage["cache_read_input_tokens"], 4096)
            self.assertEqual(usage["cache_creation_input_tokens"], 512)
            self.assertEqual(usage["subagent_spawned"], 2)
            self.assertEqual(usage["subagent_completed"], 2)
            self.assertEqual(usage["subagent_failed"], 0)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
