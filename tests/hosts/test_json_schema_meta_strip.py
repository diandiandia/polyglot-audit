"""`--json-schema` transport must not carry JSON-Schema meta keys.

2026-12-05 live run: the first driver with structured output enabled passed the
worker_result schema verbatim; the claude CLI's strict parser rejected it with
`no schema with key or ref "https://json-schema.org/draft/2020-12/schema"`,
quarantining three dispatches before the circuit breaker paused the run.
`build_command` now strips `$schema`/`$id`/`$comment` from the transport copy
(x-* keys are already stripped by `strip_x_keys`).
"""

import json
import unittest

from auditkit.hosts.claude_adapter import ClaudeDriverAdapter


class TestJsonSchemaMetaStrip(unittest.TestCase):

    def test_build_command_strips_meta_keys(self):
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://example.internal/worker_result.schema.json",
            "$comment": "authoritative contract",
            "type": "object",
            "required": ["kind"],
            "properties": {"kind": {"enum": ["hunt", "verify"]}},
        }
        adapter = ClaudeDriverAdapter(json_schema=schema)
        cmd = adapter.build_command()
        idx = cmd.index("--json-schema")
        passed = json.loads(cmd[idx + 1])
        self.assertNotIn("$schema", passed)
        self.assertNotIn("$id", passed)
        self.assertNotIn("$comment", passed)
        self.assertEqual(passed["type"], "object")
        # the adapter's own stored schema is untouched (transport-only strip)
        self.assertIn("$schema", adapter.json_schema)

    def test_build_command_without_schema_omits_flag(self):
        adapter = ClaudeDriverAdapter()
        self.assertNotIn("--json-schema", adapter.build_command())


if __name__ == "__main__":
    unittest.main()
