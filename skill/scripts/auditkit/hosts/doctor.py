"""Environment diagnostic probe and `doctor` command implementation (v2.1).

Aligned with SOFTWARE_DESIGN_V2_1.md §2.2, §4.6 and SWR21-014:
- Strictly read-only: NEVER creates or writes `<run-dir>` or `events.db`.
- Produces four-dimensional `enforced / mitigated / unknown` matrices.
- Discloses MCP non-sandbox boundary explicitly.
- Probes registered syntax tools (`universal-ctags`, `javac`, `go_list`).
- Preserves aggressive probe outcomes (fixes v1 `extra.update` overwrite bug).
- Encodes 2026-11 real-host regression disclosures (`--setting-sources user` auth
  dependency and headless default permission mode).
- Zero direct `sqlite3` imports inside `hosts/` (preserves §3.3 DAG).
"""

from __future__ import annotations

import sys
from typing import Any, Dict, List, Optional

from auditkit.hosts.capabilities import Capability, FeatureState, needs_reprobe
from auditkit.hosts.probes import (
    PROBE_LEVEL_AGGRESSIVE,
    PROBE_LEVEL_CONSERVATIVE,
    PROBE_LEVEL_HEADLESS,
    make_feature,
    probe_headless_default_permission,
    probe_host_capabilities,
    probe_mcp_stdio_handshake,
    probe_sqlite_runtime,
    probe_stdlib_modules,
    probe_syntax_tools,
    probe_user_settings_auth_dependency,
)

SESSION_MODE_SUBAGENT = "subagent"
SESSION_MODE_SEQUENTIAL_FALLBACK = "sequential_fallback"


class Doctor:
    """Probes host environment, isolation posture, and syntax tools read-only."""

    def probe(
        self,
        probe_cli: bool = False,
        probe_level: str = PROBE_LEVEL_CONSERVATIVE,
        session_mode: Optional[str] = None,
        mcp_server_cmd: Optional[List[str]] = None,
        sqlite_version: Optional[str] = None,
        cached_capabilities: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        """Execute non-destructive capability probes without touching `<run-dir>`."""
        if probe_cli and probe_level == PROBE_LEVEL_CONSERVATIVE:
            probe_level = PROBE_LEVEL_HEADLESS

        capabilities: List[Capability] = []

        # 1. Python & SQLite Core (sqlite_version injected by app or probed out-of-process)
        py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        py_min_ok = sys.version_info >= (3, 10)
        py_min_feat = (
            make_feature(
                FeatureState.ENFORCED,
                method="sys.version_info >= (3, 10)",
                evidence=f"Python {py_ver} satisfies minimum 3.10",
            )
            if py_min_ok
            else make_feature(
                FeatureState.MITIGATED,
                method="sys.version_info >= (3, 10)",
                evidence=f"Python {py_ver}",
                reason=f"Python {py_ver} is below declared v2.1 minimum 3.10",
            )
        )
        if sqlite_version:
            sqlite_feat = make_feature(
                FeatureState.ENFORCED,
                method="ledger runtime introspection (injected)",
                evidence=f"SQLite {sqlite_version} with WAL and BEGIN IMMEDIATE support",
            )
        else:
            sqlite_feat = probe_sqlite_runtime()

        core_features = {
            "python_min_version": py_min_feat,
            "sqlite_wal": sqlite_feat,
            "stdlib_offline": probe_stdlib_modules(),
            "filesystem_isolation": make_feature(
                FeatureState.MITIGATED,
                method="three-root canonical path and read-only mount enforcement",
                reason="OS user UID runs process; mitigated by frozen snapshot and path boundary checks",
            ),
            "network_isolation": make_feature(
                FeatureState.MITIGATED,
                method="runtime policy review (host CLIs require explicit OS sandbox if offline needed)",
                reason="OS socket access not restricted by core runtime alone",
            ),
            "execution_isolation": make_feature(
                FeatureState.UNKNOWN,
                method="runtime policy review (not a falsifiable probe; S4 OS sandbox checked separately)",
                reason=(
                    "runtime policy review is not a falsifiable probe; "
                    "execution isolation requires verified OS sandbox preconditions"
                ),
            ),
        }
        capabilities.append(Capability("python_core", py_ver, core_features))

        # 2. Claude CLI Adapter (independent probe + 2026-11 regression disclosures)
        capabilities.append(self._cli_capability("claude", "claude_cli", probe_level))

        # 3. Codex CLI Adapter (independent probe + 2026-11 regression disclosures)
        capabilities.append(self._cli_capability("codex", "codex_cli", probe_level))

        # 4. In-Session & MCP Adapter (always discloses MCP is NOT an OS sandbox)
        session_features = {
            "subagent_delegation": make_feature(
                FeatureState.UNKNOWN,
                method="minimal in-session sub-agent delegation trial (aggressive level)",
                reason="delegation trial not executed; must be measured in live host session",
            ),
            "sequential_session_fallback": self._sequential_fallback_feature(session_mode),
            "mcp_stdio_transport": self._mcp_transport_feature(mcp_server_cmd),
            "mcp_os_sandbox": make_feature(
                FeatureState.MITIGATED,
                method="protocol review",
                reason=(
                    "MCP protocol is a transport adapter, NOT an OS sandbox; read_artifact restricted to published IDs. "
                    "Concurrent sub-agents sharing one OS UID and the unauthenticated stdio MCP pipe can read each "
                    "other's files; the application layer cannot prevent this -- isolation requires a host- or "
                    "OS-level sub-agent sandbox (SD §3.2 二/5)"
                ),
            ),
            "hard_token_budget": make_feature(
                FeatureState.UNKNOWN,
                method="upstream token enforcement review",
                reason="in-session hosts do not provide verifiable hard token limits; tracked as soft telemetry",
            ),
        }
        capabilities.append(
            Capability("in_session", "2.1", session_features, mcp_non_sandbox_disclosed=True)
        )

        # 5. Registered Syntax Analysis Frontends (ctags / javac / go_list via probes.json)
        syntax_features = probe_syntax_tools()
        capabilities.append(Capability("syntax_frontends", "2.1", syntax_features))

        # Detect CLI upgrades against cached run capabilities when provided
        caps_dicts = [c.to_dict() for c in capabilities]
        if cached_capabilities:
            current_versions = {c["adapter"]: c["adapter_version"] for c in caps_dicts}
            stale = needs_reprobe(cached_capabilities, current_versions)
            if stale:
                for entry in caps_dicts:
                    if entry["adapter"] in stale:
                        entry["features"]["version_reprobe_required"] = make_feature(
                            FeatureState.MITIGATED,
                            method="cached vs probed CLI version comparison",
                            reason=f"CLI version changed since cached probe ({stale}); re-probed",
                        )

        return caps_dicts

    def _cli_capability(
        self,
        binary_name: str,
        adapter_name: str,
        probe_level: str,
    ) -> Capability:
        """Probe one host CLI independently without overwriting real counterexample measurements."""
        report = probe_host_capabilities(binary_name, binary_name, probe_level=probe_level)
        features = dict(report["features"])

        version_feature = features.get("version", {})
        adapter_version = (
            version_feature.get("evidence", "unknown")
            if version_feature.get("state") == FeatureState.ENFORCED
            else "unknown"
        )

        defaults = {
            "structured_output": make_feature(
                FeatureState.UNKNOWN,
                method="headless structured-output trial (aggressive level)",
                reason="Host JSON schema output enforcement unverified",
            ),
            "hard_token_budget": make_feature(
                FeatureState.UNKNOWN,
                method="single-call budget probe (aggressive level)",
                reason="Upstream token limit enforcement unverified",
            ),
            "filesystem_isolation": make_feature(
                FeatureState.UNKNOWN,
                method="write-a-file execution counterexample (aggressive level only)",
                reason=f"counterexample not executed (probe_level={probe_level})",
            ),
            "execution_isolation": make_feature(
                FeatureState.UNKNOWN,
                method="write-a-file execution counterexample (aggressive level only)",
                reason=f"counterexample not executed (probe_level={probe_level})",
            ),
            "user_settings_auth_dependency": make_feature(
                FeatureState.UNKNOWN,
                method="2026-11 regression probe (--setting-sources user auth dependency)",
                reason="counterexample probe not run at this level; adapter passes the user-settings flag defensively",
            ),
            "headless_default_permission_mode": make_feature(
                FeatureState.UNKNOWN,
                method="2026-11 regression probe (headless default permission mode)",
                reason="counterexample probe not run at this level; adapter passes an explicit mode/sandbox defensively",
            ),
        }
        if adapter_name == "claude_cli":
            defaults["network_isolation"] = make_feature(
                FeatureState.UNKNOWN,
                method="loopback socket counterexample (aggressive level only)",
                reason=f"counterexample not executed (probe_level={probe_level})",
            )
        else:
            defaults["network_isolation"] = make_feature(
                FeatureState.UNKNOWN,
                method="loopback socket counterexample (aggressive level only)",
                reason=f"counterexample not executed (probe_level={probe_level})",
            )
            defaults["config_loading"] = make_feature(
                FeatureState.UNKNOWN,
                method="target project config loading trial (aggressive level)",
                reason="Target project config loading unverified",
            )

        # Preserve already-probed feature outcomes (do not overwrite aggressive results!)
        for key, fallback_val in defaults.items():
            features.setdefault(key, fallback_val)

        # STR21-024 / SDR21-009: run the two 2026-11 counterexample probes for
        # real at headless level and above -- the historical behavior is
        # measured, never asserted (honesty red line: unknown stays unknown).
        binary = report.get("binary")
        if binary and probe_level in (PROBE_LEVEL_HEADLESS, PROBE_LEVEL_AGGRESSIVE):
            from auditkit.hosts.probes import resolve_probe_timeout

            probe_timeout = resolve_probe_timeout(binary_name)
            features["user_settings_auth_dependency"] = probe_user_settings_auth_dependency(
                binary, binary_name, timeout=probe_timeout
            )
            features["headless_default_permission_mode"] = probe_headless_default_permission(
                binary, binary_name, timeout=probe_timeout
            )

        if report["binary"] is None:
            return Capability(
                adapter_name,
                "not_installed",
                {
                    "installed": make_feature(
                        FeatureState.MITIGATED,
                        method=f"shutil.which({binary_name!r}) against PATH",
                        reason=f"{binary_name} CLI not found in PATH",
                    ),
                    "version": features.get(
                        "version",
                        make_feature(
                            FeatureState.UNKNOWN,
                            method=f"{binary_name} --version",
                            reason="CLI not installed; version probe impossible",
                        ),
                    ),
                    "user_settings_auth_dependency": defaults["user_settings_auth_dependency"],
                    "headless_default_permission_mode": defaults["headless_default_permission_mode"],
                },
            )

        return Capability(adapter_name, adapter_version, features)

    def _sequential_fallback_feature(self, session_mode: Optional[str]) -> Dict[str, Any]:
        if session_mode == SESSION_MODE_SEQUENTIAL_FALLBACK:
            return make_feature(
                FeatureState.ENFORCED,
                method="InSessionAdapter mode introspection",
                evidence="no sub-agent delegation available; main session runs tasks in bounded sequential mode",
            )
        if session_mode == SESSION_MODE_SUBAGENT:
            return make_feature(
                FeatureState.ENFORCED,
                method="InSessionAdapter mode introspection",
                evidence="sub-agent delegation available; sequential loop also supported",
            )
        return make_feature(
            FeatureState.UNKNOWN,
            method="InSessionAdapter mode introspection",
            reason="session mode not determined; adapter not instantiated or mode unset",
        )

    def _mcp_transport_feature(self, mcp_server_cmd: Optional[List[str]]) -> Dict[str, Any]:
        if mcp_server_cmd:
            return probe_mcp_stdio_handshake(mcp_server_cmd)
        return make_feature(
            FeatureState.UNKNOWN,
            method="stdio JSON-RPC initialize handshake with the MCP server (probe not run)",
            reason="handshake not executed; start the stdio MCP server and pass mcp_server_cmd",
        )
