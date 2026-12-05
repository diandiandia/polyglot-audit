"""Common driver-adapter contract and host factory (SOFTWARE_DESIGN_V2_1.md §4.6).

Both headless host adapters (`ClaudeDriverAdapter`, `CodexDriverAdapter`)
satisfy `DriverAdapter` structurally; the dispatch loop depends only on this
contract, and `build_driver_adapter` is the single place that maps a host name
to a concrete adapter with its read-only safety parameters.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Protocol, Tuple, runtime_checkable

from auditkit.hosts.claude_adapter import ClaudeDriverAdapter
from auditkit.hosts.codex_adapter import CodexDriverAdapter

DRIVER_HOSTS: Tuple[str, ...] = ("claude", "codex")


@runtime_checkable
class DriverAdapter(Protocol):
    """Headless worker invocation contract consumed by the driver dispatch loop."""

    timeout_seconds: int
    consecutive_failures: int

    def execute_worker(
        self,
        prompt: str,
        timeout: Optional[int] = None,
        attempt_id: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
        """Run one task prompt; return (parsed worker JSON, usage envelope or None)."""
        ...

    def extract_usage(self, result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        ...


def build_driver_adapter(
    host: str,
    binary: str,
    *,
    timeout_seconds: Optional[int] = None,
    add_dir: Optional[str] = None,
    output_schema: Optional[Dict[str, Any]] = None,
    use_json_events: bool = True,
) -> DriverAdapter:
    """Construct the production adapter for `host` with its mandatory read-only parameters.

    Claude: `--tools Read,Grep,Glob` + explicit `--permission-mode dontAsk` (adapter defaults),
    optional `--add-dir` for the frozen snapshot, and stripped `--json-schema`.
    Codex: `--sandbox read-only` + `-C <isolated task cwd>` (adapter defaults),
    `--json` for usage telemetry, and stripped `--output-schema`.
    """
    if host == "claude":
        adapter: DriverAdapter = ClaudeDriverAdapter(
            claude_binary=binary,
            add_dir=add_dir,
            json_schema=output_schema,
        )
    elif host == "codex":
        adapter = CodexDriverAdapter(
            codex_binary=binary,
            output_schema=output_schema,
            use_json_events=use_json_events,
        )
    else:
        raise ValueError(f"Unsupported driver host '{host}' (expected one of {DRIVER_HOSTS})")
    if timeout_seconds:
        adapter.timeout_seconds = int(timeout_seconds)
    return adapter
