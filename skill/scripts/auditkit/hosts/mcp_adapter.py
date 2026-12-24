"""Model Context Protocol (MCP) stdio JSON-RPC 2.0 server with strict artifact_id lookup (v2.1).

Aligned with SOFTWARE_DESIGN_V2_1.md §2.2, §3.3, §4.6 and SWR21-016:
- Zero `hosts -> app` imports (injects service matching `MCPServiceProtocol`).
- Exposes exactly four tools: `next`, `submit`, `status`, `read_artifact`.
- `read_artifact` strictly resolves published `artifact_id` via ledger `artifacts` table;
  arbitrary relative path reads (such as `events.db` or `claim.json`) are blocked (`PathEscapeError`).
- Explicitly discloses MCP is a transport adapter, not an OS sandbox.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol

from auditkit import __version__ as SKILL_VERSION
from auditkit.contracts.errors import (
    AuditError,
    InvalidInputError,
    LimitExceededError,
    PathEscapeError,
)
from auditkit.contracts.types import build_next_envelope
from auditkit.hosts.errors import RunMismatchError

MAX_MCP_PAYLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
MCP_DEFAULT_PROTOCOL_VERSION = "2024-11-05"
MCP_SERVER_NAME = "polyglot-audit-mcp"
LEGACY_TOOL_METHODS = ("next", "submit", "status", "read_artifact")


class MCPServiceProtocol(Protocol):
    """Minimal service contract keeping `hosts/mcp_adapter` decoupled from `app/`."""

    def next_batch(self, run_id: str, n: int = 1, *, run_dir: Optional[str] = None) -> List[Dict[str, Any]]:
        ...

    def submit(
        self,
        run_id: str,
        attempt_id: str,
        result_path_or_obj: Any,
        *,
        run_dir: Optional[str] = None,
        dry_run: bool = False,
        claim_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        ...

    def status(self, run_id: str, *, run_dir: Optional[str] = None) -> Dict[str, Any]:
        ...

    def read_published_artifact(self, run_id: str, artifact_id: str, *, run_dir: Optional[str] = None) -> Dict[str, Any]:
        ...


def read_skill_version() -> str:
    try:
        version_file = Path(__file__).resolve().parents[3] / "VERSION"
        text = version_file.read_text(encoding="utf-8").strip()
        return text or SKILL_VERSION
    except OSError:
        return SKILL_VERSION


def _object_schema(properties: Dict[str, Any], required: list) -> Dict[str, Any]:
    return {"type": "object", "properties": properties, "required": required}


MCP_TOOL_DEFINITIONS = [
    {
        "name": "next",
        "description": "Claim next batch of audit tasks (token-free stdout DTO; in-session 0600 claim.json written to disk).",
        "inputSchema": _object_schema(
            {
                "run_id": {"type": "string"},
                "batch_size": {"type": "integer"},
            },
            ["run_id"],
        ),
    },
    {
        "name": "submit",
        "description": "Submit a worker result for an attempt via AuditService single-transaction validation.",
        "inputSchema": _object_schema(
            {
                "run_id": {"type": "string"},
                "attempt_id": {"type": "string"},
                "result": {"type": "object"},
                "claim_token": {"type": "string"},
                "dry_run": {"type": "boolean"},
            },
            ["run_id", "attempt_id", "result"],
        ),
    },
    {
        "name": "status",
        "description": "Read run state, coverage layers, three-bucket summary, and capability disclosures.",
        "inputSchema": _object_schema({"run_id": {"type": "string"}}, ["run_id"]),
    },
    {
        "name": "read_artifact",
        "description": "Read a published artifact strictly by registered `artifact_id` in the artifacts table (arbitrary paths forbidden).",
        "inputSchema": _object_schema(
            {
                "run_id": {"type": "string"},
                "artifact_id": {"type": "string"},
            },
            ["run_id", "artifact_id"],
        ),
    },
]


class MCPMethodNotFoundError(Exception):
    JSONRPC_CODE = -32601

    def __init__(self, method: object) -> None:
        super().__init__(f"Method not found: {method}")
        self.method = method


class MCPServer:
    """Stdio JSON-RPC 2.0 MCP server delegating cleanly to injected AuditService."""

    def __init__(self, run_dir: str | Path, service: MCPServiceProtocol) -> None:
        self.run_dir = Path(run_dir)
        self.service = service

    def handle_protocol(self, method: object, params: object) -> Any:
        if not isinstance(method, str):
            raise MCPMethodNotFoundError(method)
        if not isinstance(params, dict):
            params = {}

        if method == "initialize":
            client_version = params.get("protocolVersion")
            protocol_version = (
                client_version if isinstance(client_version, str) and client_version else MCP_DEFAULT_PROTOCOL_VERSION
            )
            return {
                "protocolVersion": protocol_version,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": MCP_SERVER_NAME,
                    "version": read_skill_version(),
                    "osSandbox": False,
                },
            }

        if method == "notifications/initialized" or method.startswith("notifications/"):
            return {}

        if method == "tools/list":
            return {"tools": [dict(tool) for tool in MCP_TOOL_DEFINITIONS]}

        if method == "tools/call":
            return self._handle_tools_call(params)

        if method in LEGACY_TOOL_METHODS:
            return self.handle_call(method, params)

        raise MCPMethodNotFoundError(method)

    def _handle_tools_call(self, params: Dict[str, Any]) -> Dict[str, Any]:
        name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}
        try:
            result = self.handle_call(name if isinstance(name, str) else "", arguments)
        except AuditError as tool_error:
            return {
                "content": [{"type": "text", "text": json.dumps(tool_error.to_dict(), ensure_ascii=False)}],
                "isError": True,
            }
        return {
            "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, sort_keys=True)}],
            "isError": False,
        }

    def handle_call(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        if tool_name in ("next", "submit", "status", "read_artifact"):
            run_id = str(arguments.get("run_id") or "").strip()
            if not run_id:
                raise InvalidInputError(f"MCP '{tool_name}' requires a non-empty 'run_id'")

        if tool_name == "next":
            raw_batch = arguments.get("batch_size", 1)
            if isinstance(raw_batch, bool):
                raise InvalidInputError("MCP 'next' batch_size must be a positive integer")
            try:
                batch = int(raw_batch)
            except (TypeError, ValueError) as exc:
                raise InvalidInputError(f"MCP 'next' invalid batch_size: {raw_batch!r}") from exc
            if batch <= 0 or batch > 100:
                raise InvalidInputError(f"MCP 'next' batch_size must be in 1..100, got {batch}")
            claims = self.service.next_batch(run_id, batch, run_dir=str(self.run_dir))
            st = self.service.status(run_id, run_dir=str(self.run_dir)) if hasattr(self.service, "status") else {}
            return build_next_envelope(claims, st)

        if tool_name == "submit":
            attempt_id = str(arguments.get("attempt_id") or "").strip()
            if not attempt_id:
                raise InvalidInputError("MCP submit requires non-empty 'attempt_id'")
            result = arguments.get("result")
            if result is None:
                raise InvalidInputError("MCP submit requires 'result' payload")
            result_bytes = (
                result.encode("utf-8")
                if isinstance(result, str)
                else json.dumps(result, sort_keys=True).encode("utf-8")
            )
            if len(result_bytes) > MAX_MCP_PAYLOAD_BYTES:
                raise LimitExceededError("Submitted result exceeds maximum MCP payload limit of 5MB")
            return self.service.submit(
                run_id,
                attempt_id,
                result,
                run_dir=str(self.run_dir),
                dry_run=bool(arguments.get("dry_run", False)),
                claim_token=arguments.get("claim_token"),
            )

        if tool_name == "status":
            return self.service.status(run_id, run_dir=str(self.run_dir))

        if tool_name == "read_artifact":
            if "relative_path" in arguments and "artifact_id" not in arguments:
                raise PathEscapeError(
                    "read_artifact strictly forbids path-based access (`relative_path`); supply a registered `artifact_id`"
                )
            artifact_id = str(arguments.get("artifact_id") or "")
            if not artifact_id or "/" in artifact_id or "\\" in artifact_id or ".." in artifact_id:
                raise PathEscapeError(f"Invalid artifact_id '{artifact_id}'; path-like identifiers forbidden")
            return self.service.read_published_artifact(run_id, artifact_id, run_dir=str(self.run_dir))

        raise InvalidInputError(f"Unknown MCP tool: {tool_name}")


class McpRunAdapter:
    """Run-bound MCP adapter preventing cross-run access and path-based reads."""

    def __init__(self, run_dir: str | Path, service: MCPServiceProtocol, run_id: str) -> None:
        self.server = MCPServer(run_dir, service)
        self.run_id = run_id

    def _require_run(self, run_id: str) -> None:
        if run_id != self.run_id:
            raise RunMismatchError(
                f"run_id '{run_id}' does not match bound run '{self.run_id}'",
                details={"provided_run_id": run_id, "bound_run_id": self.run_id},
            )

    def next(self, run_id: str, batch_size: int = 1) -> Dict[str, Any]:
        self._require_run(run_id)
        return self.server.handle_call("next", {"run_id": run_id, "batch_size": batch_size})

    def submit(
        self,
        run_id: str,
        attempt_id: str,
        result: Any,
        *,
        claim_token: Optional[str] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        self._require_run(run_id)
        return self.server.handle_call(
            "submit",
            {
                "run_id": run_id,
                "attempt_id": attempt_id,
                "result": result,
                "claim_token": claim_token,
                "dry_run": dry_run,
            },
        )

    def status(self, run_id: str) -> Dict[str, Any]:
        self._require_run(run_id)
        return self.server.handle_call("status", {"run_id": run_id})

    def read_artifact(self, run_id: str, artifact_id: str) -> Dict[str, Any]:
        self._require_run(run_id)
        return self.server.handle_call("read_artifact", {"run_id": run_id, "artifact_id": artifact_id})

