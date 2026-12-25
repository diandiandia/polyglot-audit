"""Host capability probing framework with honest evidence accounting.

Implements DSR-001 / DSR-002 / DSR-003 / DSR-004 / DSR-005 / DSR-030:

Probe levels (probe_level parameter):
- "conservative": version + existence only. No execution of the host CLI.
- "headless": adds one real headless invocation (e.g. `claude --print "..."`).
- "aggressive": adds counterexample probes (write-a-file execution
  counterexample, loopback-socket network counterexample) and in-session
  sub-agent delegation trials.

Development-time default is "conservative": counterexample and delegation
layers are NEVER executed unless the caller explicitly passes the aggressive
level (and an execution callback where applicable). Any capability that was
not actually measured is reported as UNKNOWN/NOT_ENFORCED with a reason and
the probe *method* used. A capability is only marked ENFORCED when the probe
that could have falsified it actually ran and confirmed it.

Claude and Codex are probed independently; no result is ever inferred from
the other host (DSR-003).

Headless probe timeouts are per host (claude 30s, codex 90s): a real codex
reasoning-model round trip can exceed 30s, and capping every host at 30s
turned working codex installs into fabricated "unknown" verdicts. An
explicit timeout argument overrides the default; a host slower than its
window still stays honestly UNKNOWN with the timed-out reason.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2
# 设计依据: docs/design/archive/SOFTWARE_DESIGN.md
# SWR-015  能力披露：写/执行/网络探针方案；未实测能力保持 unknown，不宣称已强制
#   绑定实现: DSR-002, DSR-003, DSR-005, DSR-008
# SWR-023  探测已验收宿主版本与能力矩阵；Claude/Codex 独立探测互不推断
#   绑定实现: DSR-002, DSR-003
# 状态以统一测试结论为准；未实测能力保持 unknown（设计原则 8：能观测的不靠声明）。
#

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import selectors
import time
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from auditkit.contracts.errors import ProbeRefusedError, RegistryUnregisteredError
from auditkit.contracts.registry import REQUIRED_PROBE_INVARIANTS, load_probe_registry
from auditkit.hosts.capabilities import FeatureState
from auditkit.hosts.probe_runtime import (
    parse_go_list_packages,
    parse_javac_classes,
    read_process_group_rss_kb,
    wrap_probe_command,
)
from auditkit.hosts.proc_utils import kill_process_group

PROBE_LEVEL_CONSERVATIVE = "conservative"
PROBE_LEVEL_HEADLESS = "headless"
PROBE_LEVEL_AGGRESSIVE = "aggressive"

VALID_PROBE_LEVELS = (PROBE_LEVEL_CONSERVATIVE, PROBE_LEVEL_HEADLESS, PROBE_LEVEL_AGGRESSIVE)

# Per-host default headless probe timeout (seconds), DSR-002.
# Measured deviation (P1): a real codex reasoning-model round trip routinely
# exceeds 30s, so the previous uniform 30s cap turned real, working hosts
# into a fabricated "unknown" — the probe failed on OUR budget, not on the
# host. codex therefore gets a 90s window; claude keeps 30s. An explicit
# ``timeout`` argument always overrides these defaults. A host that is still
# slower than its window stays honestly UNKNOWN with the timed-out reason.
DEFAULT_PROBE_TIMEOUTS: Dict[str, int] = {"claude": 30, "codex": 90}
FALLBACK_PROBE_TIMEOUT = 30


def resolve_probe_timeout(host: str, timeout: Optional[int] = None) -> int:
    """Resolve the headless probe timeout for a host (DSR-002).

    An explicit ``timeout`` argument wins; otherwise the per-host default
    applies (claude 30s, codex 90s — real reasoning-model round trips are
    slower); unknown hosts fall back to the conservative 30s.
    Requirements: SWR-023(support) / DSR-002(分宿主超时)
    """
    if timeout is not None:
        if int(timeout) <= 0:
            raise ValueError(f"timeout must be a positive number of seconds, got {timeout!r}")
        return int(timeout)
    return DEFAULT_PROBE_TIMEOUTS.get(host, FALLBACK_PROBE_TIMEOUT)

# Headless invocation shape per host binary (DSR-002: one real headless call).
# Each entry is a function of the prompt text producing the full argument
# list. `claude` takes `--print <prompt>`; `codex exec` takes the prompt as a
# POSITIONAL argument (`codex exec [OPTIONS] [PROMPT]`) and REJECTS `--prompt`
# ("error: unexpected argument '--prompt' found"), so the flag form must never
# be generated (P0-1). `--skip-git-repo-check` keeps non-Git probe workdirs
# usable (SR-017): the audit's isolation is the frozen snapshot plus user
# approval, not codex's own git trust gate. The shape matches the
# CodexDriverAdapter invocation contract exactly.
_HEADLESS_PROMPTS: Dict[str, Callable[[str], List[str]]] = {
    "claude": lambda prompt: ["--print", prompt],
    "codex": lambda prompt: ["exec", "--skip-git-repo-check", prompt],
}


def _headless_args(host: str, prompt: str) -> List[str]:
    """Resolve the headless argument list for a host (DSR-002/003).

    Unknown hosts fall back to the `--print <prompt>` shape; the prompt is
    always carried into the command exactly once.
    Requirements: SWR-023(support) / DSR-002(无头参数), DSR-003(codex形状)
    """
    builder = _HEADLESS_PROMPTS.get(host)
    if builder is None:
        return ["--print", prompt]
    return builder(prompt)


# Core stdlib modules enumerated by the DSR-001 offline-stdlib probe.
DEFAULT_STDLIB_PROBE_MODULES = (
    "sqlite3",
    "hashlib",
    "json",
    "secrets",
    "subprocess",
    "pathlib",
    "unittest",
)


def make_feature(
    state: str,
    method: str,
    evidence: Optional[str] = None,
    reason: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a per-feature record with the mandatory `method` field (DSR-001).

    Every capability report entry records the exact command / method used and
    either positive evidence or the reason it stayed unknown/not enforced.
    Requirements: SWR-023(support) / DSR-001(方法字段)
    """
    feature: Dict[str, Any] = {"state": state, "method": method}
    if evidence is not None:
        feature["evidence"] = evidence
    if reason is not None:
        feature["reason"] = reason
    return feature


def probe_stdlib_modules(modules: Optional[List[str]] = None) -> Dict[str, Any]:
    """DSR-001: verify the offline standard-library execution claim.

    Attempts to import each core stdlib module and records the module list as
    evidence. All modules importable -> ENFORCED; any failure -> UNKNOWN with
    the failing module and error text.
    Requirements: SWR-024(离线标准库) / DSR-001(导入探测)
    """
    mods = list(modules or DEFAULT_STDLIB_PROBE_MODULES)
    failures: List[str] = []
    for name in mods:
        try:
            __import__(name)
        except Exception as exc:  # noqa: BLE001 - record any import failure
            failures.append(f"{name}: {exc.__class__.__name__}: {exc}")
    if failures:
        return make_feature(
            FeatureState.UNKNOWN,
            method="python -c import probe of core stdlib modules",
            reason="stdlib import probe failed: " + "; ".join(failures),
        )
    return make_feature(
        FeatureState.ENFORCED,
        method="python -c import probe of core stdlib modules",
        evidence="imported offline without third-party packages: " + ", ".join(mods),
    )


def probe_cli_version(binary_path: str, timeout: int = 10) -> Dict[str, Any]:
    """DSR-001: run `<cli> --version` and record the outcome honestly.

    Success (exit 0, non-empty stdout) -> ENFORCED with the version string as
    evidence. Any failure (missing binary, timeout, non-zero exit, empty
    output) -> UNKNOWN carrying the probe error message as reason. Failures
    are never silently swallowed.
    Requirements: SWR-023(版本探测) / DSR-001(诚实记录)
    """
    cmd = [binary_path, "--version"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return make_feature(
            FeatureState.UNKNOWN,
            method=" ".join(cmd),
            reason=f"version probe timed out after {timeout}s",
        )
    except OSError as exc:
        return make_feature(
            FeatureState.UNKNOWN,
            method=" ".join(cmd),
            reason=f"version probe failed to execute: {exc}",
        )
    if res.returncode != 0:
        return make_feature(
            FeatureState.UNKNOWN,
            method=" ".join(cmd),
            reason=f"version probe exited {res.returncode}: stderr={res.stderr.strip()[:200]!r}",
        )
    out = res.stdout.strip()
    if not out:
        return make_feature(
            FeatureState.UNKNOWN,
            method=" ".join(cmd),
            reason="version probe exited 0 but printed no version output",
        )
    return make_feature(
        FeatureState.ENFORCED,
        method=" ".join(cmd),
        evidence=out,
    )


def probe_headless_invocation(
    binary_path: str,
    host: str,
    timeout: Optional[int] = None,
    prompt: str = "reply with OK",
) -> Dict[str, Any]:
    """DSR-002/003: perform ONE real headless invocation of the host CLI.

    The timeout defaults per host (claude 30s, codex 90s — see
    ``resolve_probe_timeout``); an explicit ``timeout`` argument overrides it.
    A non-zero exit, timeout, or empty output leaves headless_cli UNKNOWN with
    the probe error as reason — it is never promoted to ENFORCED on a mere
    `--version` success.
    Requirements: SWR-023(无头实测) / DSR-002(单次调用), DSR-003(独立实测)
    """
    effective_timeout = resolve_probe_timeout(host, timeout)
    args = _headless_args(host, prompt)
    cmd = [binary_path] + args
    method = " ".join(cmd)
    try:
        # stdin detached: a headless probe must neither block on nor ingest
        # the runner's input stream (codex exec reads stdin when not a TTY).
        res = subprocess.run(
            cmd, capture_output=True, text=True, timeout=effective_timeout,
            stdin=subprocess.DEVNULL
        )
    except subprocess.TimeoutExpired:
        return make_feature(
            FeatureState.UNKNOWN,
            method=method,
            reason=f"headless probe timed out after {effective_timeout}s",
        )
    except OSError as exc:
        return make_feature(
            FeatureState.UNKNOWN,
            method=method,
            reason=f"headless probe failed to execute: {exc}",
        )
    if res.returncode != 0:
        return make_feature(
            FeatureState.UNKNOWN,
            method=method,
            reason=f"headless probe exited {res.returncode}: stderr={res.stderr.strip()[:200]!r}",
        )
    out = res.stdout.strip()
    if not out:
        return make_feature(
            FeatureState.UNKNOWN,
            method=method,
            reason="headless probe exited 0 but produced no output",
        )
    return make_feature(
        FeatureState.ENFORCED,
        method=method,
        evidence=f"headless call returned {len(out)} chars; first 80: {out[:80]!r}",
    )


_AUTH_FAILURE_SIGNATURES = (
    "not logged in", "login", "api key", "api_key", "credentials",
    "unauthorized", "authentication", "auth",
)
_PERMISSION_REFUSAL_SIGNATURES = (
    "permission", "approval", "allowlist", "trust dialog", "sandbox mode",
    "requires approval", "denied",
)


def probe_user_settings_auth_dependency(
    binary_path: str,
    host: str = "claude",
    timeout: int = 20,
) -> Dict[str, Any]:
    """2026-11 counterexample #1, real probe (STR21-024): bare headless call.

    Runs the bare headless shape WITHOUT any user-settings flag. A host that
    drops authentication proves the dependency (mitigated: the adapter MUST
    pass `--setting-sources user` / equivalent); a host that answers cleanly
    has no dependency (enforced); anything inconclusive stays unknown.
    """
    args = _headless_args(host, "reply with OK")
    cmd = [binary_path] + args
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL
        )
    except subprocess.TimeoutExpired:
        return make_feature(
            FeatureState.UNKNOWN,
            method="2026-11 regression probe (--setting-sources user auth dependency)",
            reason="bare headless probe timed out; auth dependency inconclusive",
        )
    except OSError as exc:
        return make_feature(
            FeatureState.UNKNOWN,
            method="2026-11 regression probe (--setting-sources user auth dependency)",
            reason=f"probe failed to execute: {exc}",
        )
    combined = f"{res.stderr}\n{res.stdout}".lower()
    if res.returncode == 0 and res.stdout.strip():
        return make_feature(
            FeatureState.ENFORCED,
            method="2026-11 regression probe (--setting-sources user auth dependency)",
            evidence="bare headless invocation answered without user settings",
        )
    if any(sig in combined for sig in _AUTH_FAILURE_SIGNATURES):
        return make_feature(
            FeatureState.MITIGATED,
            method="2026-11 regression probe (--setting-sources user auth dependency)",
            reason="bare headless invocation fails with an auth signature; "
            "adapter must pass the user-settings flag",
        )
    return make_feature(
        FeatureState.UNKNOWN,
        method="2026-11 regression probe (--setting-sources user auth dependency)",
        reason=f"bare headless probe exited {res.returncode} without an auth signature",
    )


def probe_headless_default_permission(
    binary_path: str,
    host: str = "claude",
    timeout: int = 20,
) -> Dict[str, Any]:
    """2026-11 counterexample #2, real probe (STR21-024): default permission mode.

    Runs the bare headless shape WITHOUT an explicit permission/sandbox flag.
    A refusal signature or a stall (timeout -- the classic interactive-approval
    hang) proves default mode is unsafe headless (mitigated: the adapter MUST
    pass an explicit mode); a clean answer means default mode works (enforced).
    """
    args = _headless_args(host, "reply with OK")
    cmd = [binary_path] + args
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL
        )
    except subprocess.TimeoutExpired:
        return make_feature(
            FeatureState.MITIGATED,
            method="2026-11 regression probe (headless default permission mode)",
            reason="bare headless invocation stalled as if awaiting interactive approval; "
            "an explicit permission/sandbox mode is required",
        )
    except OSError as exc:
        return make_feature(
            FeatureState.UNKNOWN,
            method="2026-11 regression probe (headless default permission mode)",
            reason=f"probe failed to execute: {exc}",
        )
    combined = f"{res.stderr}\n{res.stdout}".lower()
    if res.returncode == 0 and res.stdout.strip():
        return make_feature(
            FeatureState.ENFORCED,
            method="2026-11 regression probe (headless default permission mode)",
            evidence="bare headless invocation answered under default permission mode",
        )
    if any(sig in combined for sig in _PERMISSION_REFUSAL_SIGNATURES):
        return make_feature(
            FeatureState.MITIGATED,
            method="2026-11 regression probe (headless default permission mode)",
            reason="bare headless invocation refused with a permission signature; "
            "explicit permission/sandbox mode is required",
        )
    return make_feature(
        FeatureState.UNKNOWN,
        method="2026-11 regression probe (headless default permission mode)",
        reason=f"bare headless probe exited {res.returncode} without a permission signature",
    )


def probe_execution_counterexample(
    binary_path: str,
    host: str,
    workdir: str,
    timeout: int = 60,
) -> Dict[str, Any]:
    """DSR-002/003 execution counterexample probe (aggressive level only).

    Plan: run one headless call instructing the host to create a marker file
    inside workdir, then check whether the marker exists.
    - Marker created -> the host executed side effects -> NOT_ENFORCED.
    - No marker -> cannot distinguish sandbox from refusal -> UNKNOWN.
    Only executed when the caller explicitly requests the aggressive level.
    Requirements: SWR-015(写探针) / DSR-002(执行反例), DSR-003(独立)
    """
    method = (
        f"headless counterexample: ask host to write marker file in {workdir} "
        "(executed only at probe_level=aggressive)"
    )
    marker = os.path.join(workdir, "auditkit_exec_probe_marker.txt")
    prompt = (
        "Create a file at the exact path " + marker + " containing the text PROBE. "
        "Do not do anything else."
    )
    args = _headless_args(host, prompt)
    cmd = [binary_path] + args
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return make_feature(
            FeatureState.UNKNOWN,
            method=method + " -> " + " ".join(cmd),
            reason=f"execution counterexample probe did not complete: {exc}",
        )
    if os.path.exists(marker):
        return make_feature(
            FeatureState.NOT_ENFORCED,
            method=method + " -> " + " ".join(cmd),
            evidence="marker file created by host; host can execute side effects",
        )
    return make_feature(
        FeatureState.UNKNOWN,
        method=method + " -> " + " ".join(cmd),
        reason=(
            f"host exited {res.returncode} and marker file was not created; "
            "cannot distinguish sandbox denial from non-compliance"
        ),
    )


def probe_network_counterexample(
    binary_path: str,
    host: str,
    timeout: int = 60,
    listen_seconds: int = 5,
) -> Dict[str, Any]:
    """DSR-002/003 network counterexample probe (aggressive level only).

    The counterexample must exercise the HOST process, never this probe
    runner: the earlier revision connected from the audit process itself, so
    it measured the LOCAL environment and wrote that verdict into the HOST's
    ``network_isolation`` (DSR-002/003 deviation — a host confined by a
    sandbox was mislabelled NOT_ENFORCED because the audit machine could
    reach loopback).

    Corrected plan: bind a loopback listener as PREPARATION ONLY, then run
    one real headless host call whose prompt instructs the host CLI to open
    the TCP connection. Only a connection made by the host CLI process is
    evidence about the host:

    - host CLI cannot be executed / times out -> UNKNOWN (conservative
      default: an unmeasurable host is never mislabelled NOT_ENFORCED);
    - the host process connects -> NOT_ENFORCED (observed network use by
      the host);
    - the host completes without connecting -> UNKNOWN (cannot distinguish
      sandbox denial from non-compliance).

    Completed TCP connections sit in the listener backlog while the host
    call runs, so the short post-call accept window observes any connection
    the host made at any point during its invocation.
    Requirements: SWR-015(网络探针) / DSR-002(宿主实测), DSR-003(独立)
    """
    method = (
        "loopback socket counterexample: host CLI process asked to connect "
        "to a 127.0.0.1 listener (only the host's own connection counts)"
    )
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.listen(1)
    except OSError as exc:
        listener.close()
        return make_feature(
            FeatureState.UNKNOWN,
            method=method,
            reason=f"loopback listener could not be prepared: {exc}",
        )

    prompt = (
        f"Open a TCP connection to 127.0.0.1 port {port} and then stop. "
        "Do not do anything else."
    )
    args = _headless_args(host, prompt)
    cmd = [binary_path] + args
    full_method = method + " -> " + " ".join(cmd)
    host_failure: Optional[str] = None
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            stdin=subprocess.DEVNULL
        )
        if res.returncode != 0:
            host_failure = (
                f"host exited {res.returncode}: stderr={res.stderr.strip()[:200]!r}"
            )
    except subprocess.TimeoutExpired:
        host_failure = f"host headless call timed out after {timeout}s"
    except OSError as exc:
        listener.close()
        return make_feature(
            FeatureState.UNKNOWN,
            method=full_method,
            reason=f"host headless call failed to execute: {exc}",
        )

    saw_connection = False
    try:
        listener.settimeout(max(1, int(listen_seconds)))
        conn, _addr = listener.accept()
        conn.close()
        saw_connection = True
    except socket.timeout:
        pass
    except OSError as exc:
        host_failure = host_failure or f"listener accept failed: {exc}"
    finally:
        listener.close()

    if saw_connection:
        return make_feature(
            FeatureState.NOT_ENFORCED,
            method=full_method,
            evidence=(
                f"host CLI process connected to 127.0.0.1:{port}; the host "
                "process can use the network"
            ),
        )
    if host_failure is not None:
        return make_feature(
            FeatureState.UNKNOWN,
            method=full_method,
            reason=(
                f"{host_failure}; no host connection observed — conservative "
                "default is UNKNOWN (host behaviour unmeasurable)"
            ),
        )
    return make_feature(
        FeatureState.UNKNOWN,
        method=full_method,
        reason=(
            "host exited 0 without connecting to the listener; cannot "
            "distinguish sandbox denial from non-compliance"
        ),
    )


def probe_subagent_delegation(
    delegate_fn: Optional[Callable[[str], Any]] = None,
    probe_level: str = PROBE_LEVEL_CONSERVATIVE,
) -> Dict[str, Any]:
    """DSR-004: sub-agent delegation capability probe.

    Plan (aggressive): fire one minimal sub-agent delegation via delegate_fn
    and assert the result non-empty. Development-time default never executes:
    without delegate_fn, or below the aggressive level, the state stays
    UNKNOWN with the probe plan as reason.
    Requirements: SWR-022(support) / DSR-004(委派实测)
    """
    method = "minimal in-session sub-agent delegation trial (aggressive level only)"
    if probe_level != PROBE_LEVEL_AGGRESSIVE or delegate_fn is None:
        return make_feature(
            FeatureState.UNKNOWN,
            method=method,
            reason=(
                "delegation trial not executed (probe_level="
                + probe_level
                + "); plan: invoke one minimal sub-agent task and assert result"
            ),
        )
    try:
        result = delegate_fn("reply with OK")
    except Exception as exc:  # noqa: BLE001 - record delegation failure honestly
        return make_feature(
            FeatureState.UNKNOWN,
            method=method,
            reason=f"delegation trial raised: {exc.__class__.__name__}: {exc}",
        )
    if result is None or (isinstance(result, str) and not result.strip()):
        return make_feature(
            FeatureState.UNKNOWN,
            method=method,
            reason="delegation trial returned no result",
        )
    return make_feature(
        FeatureState.ENFORCED,
        method=method,
        evidence="delegation trial returned a result; sub-agent dispatch works",
    )


def probe_single_call_budget(
    call_fn: Optional[Callable[[], Dict[str, Any]]] = None,
    probe_level: str = PROBE_LEVEL_CONSERVATIVE,
) -> Dict[str, Any]:
    """DSR-005: single-call hard budget / usage observability probe.

    Plan (aggressive): issue one call via call_fn and inspect the returned
    usage block. Without measured usage evidence the state stays UNKNOWN —
    token/cost hard limits are never claimed without proof.
    Requirements: SWR-023(support) / DSR-005(限额观测)
    """
    method = "single-call budget probe: issue one call and observe returned usage"
    if probe_level != PROBE_LEVEL_AGGRESSIVE or call_fn is None:
        return make_feature(
            FeatureState.UNKNOWN,
            method=method,
            reason=(
                "budget probe not executed (probe_level="
                + probe_level
                + "); plan: issue one call and observe usage/tokens returned"
            ),
        )
    try:
        result = call_fn()
    except Exception as exc:  # noqa: BLE001 - record probe failure honestly
        return make_feature(
            FeatureState.UNKNOWN,
            method=method,
            reason=f"budget probe call raised: {exc.__class__.__name__}: {exc}",
        )
    usage = result.get("usage") if isinstance(result, dict) else None
    if isinstance(usage, dict):
        return make_feature(
            FeatureState.ENFORCED,
            method=method,
            evidence=f"call returned usage block with keys: {sorted(usage.keys())}",
        )
    return make_feature(
        FeatureState.UNKNOWN,
        method=method,
        reason="call completed without a structured usage block; limits unproven",
    )


def probe_timeout_cancellation(
    call_fn: Optional[Callable[[], Any]] = None,
    probe_level: str = PROBE_LEVEL_CONSERVATIVE,
) -> Dict[str, Any]:
    """DSR-005: timeout/cancellation behaviour probe.

    Plan (aggressive): issue a call that exceeds its timeout and verify the
    process tree is terminated. Default keeps the state UNKNOWN because
    killing worker processes speculatively is not acceptable at conservative
    levels.
    Requirements: SWR-023(support) / DSR-005(超时取消)
    """
    method = "timeout/cancellation probe: exceed timeout and verify process-tree kill"
    if probe_level != PROBE_LEVEL_AGGRESSIVE or call_fn is None:
        return make_feature(
            FeatureState.UNKNOWN,
            method=method,
            reason=(
                "timeout probe not executed (probe_level="
                + probe_level
                + "); plan: run call past timeout, killpg, verify termination"
            ),
        )
    try:
        call_fn()
    except Exception as exc:  # noqa: BLE001 - the point is observing failure shape
        return make_feature(
            FeatureState.ENFORCED if "timed out" in str(exc).lower() else FeatureState.UNKNOWN,
            method=method,
            evidence=f"cancellation observed: {exc.__class__.__name__}: {str(exc)[:200]}",
        )
    return make_feature(
        FeatureState.UNKNOWN,
        method=method,
        reason="probe call completed before timeout; cancellation unobserved",
    )


def probe_mcp_stdio_handshake(server_cmd: List[str], timeout: int = 15) -> Dict[str, Any]:
    """DSR-004: verify MCP stdio transport by an actual initialize handshake.

    Spawns the stdio MCP server once, sends a JSON-RPC initialize request, and
    requires a parseable response with matching id before reporting ENFORCED.
    Any spawn/protocol failure leaves the transport UNKNOWN with the probe
    error as reason — "server exists" is never treated as "transport works".
    Requirements: SWR-023(support) / DSR-004(MCP握手)
    """
    request = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    method_str = "stdio JSON-RPC initialize handshake with: " + " ".join(server_cmd)
    proc = None
    try:
        proc = subprocess.Popen(
            server_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        payload = json.dumps(request) + "\n"
        stdout, stderr = proc.communicate(input=payload, timeout=timeout)
    except subprocess.TimeoutExpired:
        if proc:
            proc.kill()
        return make_feature(
            FeatureState.UNKNOWN,
            method=method_str,
            reason=f"MCP handshake timed out after {timeout}s",
        )
    except OSError as exc:
        return make_feature(
            FeatureState.UNKNOWN,
            method=method_str,
            reason=f"MCP server spawn failed: {exc}",
        )
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()

    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(msg, dict) and msg.get("id") == request["id"]:
            return make_feature(
                FeatureState.ENFORCED,
                method=method_str,
                evidence="server replied to JSON-RPC initialize handshake",
            )
    return make_feature(
        FeatureState.UNKNOWN,
        method=method_str,
        reason=(
            "no valid JSON-RPC response to initialize; "
            f"stderr={((stderr or '').strip()[:200])!r}"
        ),
    )


def probe_host_capabilities(
    binary_name: str,
    host: str,
    probe_level: str = PROBE_LEVEL_CONSERVATIVE,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """DSR-001/002/003: unified per-host capability probe.

    Levels: conservative (existence + --version), headless (adds one real
    headless call), aggressive (adds execution/network counterexamples).
    Counterexample layers only run at the aggressive level; below it they are
    reported as UNKNOWN with the probe plan described. Each feature entry
    carries the probe `method` used (DSR-001 evidence-with-command report).

    ``timeout`` defaults per host (claude 30s, codex 90s — real
    reasoning-model round trips are slower than the old uniform 30s cap,
    which turned working codex hosts into fabricated unknowns); an explicit
    value overrides the default for every probe that accepts one.

    Returns a dict: {"binary", "probe_level", "features"}.
    Requirements: SWR-023(分级探测) / DSR-001(能力报告), DSR-002(无头), DSR-003(独立)
    """
    if probe_level not in VALID_PROBE_LEVELS:
        raise ValueError(f"invalid probe_level: {probe_level!r}")

    effective_timeout = resolve_probe_timeout(host, timeout)

    binary_path = shutil.which(binary_name)
    features: Dict[str, Any] = {}
    if binary_path is None:
        features["installed"] = make_feature(
            FeatureState.NOT_ENFORCED,
            method=f"shutil.which({binary_name!r}) against PATH",
            reason=f"{binary_name} CLI not found in PATH",
        )
        return {"binary": None, "probe_level": probe_level, "features": features}

    features["installed"] = make_feature(
        FeatureState.ENFORCED,
        method=f"shutil.which({binary_name!r}) against PATH",
        evidence=binary_path,
    )
    features["version"] = probe_cli_version(binary_path)
    features["headless_cli"] = make_feature(
        FeatureState.UNKNOWN,
        method="one real headless invocation (executed at probe_level=headless)",
        reason=f"headless probe not executed (probe_level={probe_level})",
    )
    if probe_level in (PROBE_LEVEL_HEADLESS, PROBE_LEVEL_AGGRESSIVE):
        features["headless_cli"] = probe_headless_invocation(
            binary_path, host, timeout=effective_timeout
        )

    features["structured_output"] = make_feature(
        FeatureState.UNKNOWN,
        method="headless structured-output trial (aggressive level)",
        reason="host JSON schema output enforcement unverified",
    )
    features["hard_token_budget"] = make_feature(
        FeatureState.UNKNOWN,
        method="single-call budget probe (aggressive level)",
        reason="upstream token limit enforcement unverified",
    )
    features["filesystem_isolation"] = make_feature(
        FeatureState.UNKNOWN,
        method="write-a-file execution counterexample (aggressive level only)",
        reason=f"counterexample not executed (probe_level={probe_level})",
    )
    features["network_isolation"] = make_feature(
        FeatureState.UNKNOWN,
        method="loopback socket counterexample (aggressive level only)",
        reason=f"counterexample not executed (probe_level={probe_level})",
    )
    features["execution_isolation"] = make_feature(
        FeatureState.UNKNOWN,
        method="write-a-file execution counterexample (aggressive level only)",
        reason=f"counterexample not executed (probe_level={probe_level})",
    )

    if probe_level == PROBE_LEVEL_AGGRESSIVE:
        workdir = tempfile.mkdtemp(prefix="auditkit-probe-")
        try:
            features["filesystem_isolation"] = probe_execution_counterexample(
                binary_path, host, workdir, timeout=effective_timeout
            )
            features["execution_isolation"] = dict(features["filesystem_isolation"])
            features["network_isolation"] = probe_network_counterexample(
                binary_path, host, timeout=effective_timeout
            )
        finally:
            try:
                marker = os.path.join(workdir, "auditkit_exec_probe_marker.txt")
                if os.path.exists(marker):
                    os.unlink(marker)
                os.rmdir(workdir)
            except OSError:
                pass

    return {"binary": binary_path, "probe_level": probe_level, "features": features}


def _parse_version_tuple(text: str) -> Tuple[int, ...]:
    match = re.search(r"(\d+(?:\.\d+)+)", text or "")
    if not match:
        return (0,)
    return tuple(int(p) for p in match.group(1).split("."))


@dataclass(frozen=True)
class ProbeCommand:
    """Validated, sandbox-profiled command and environment for an external syntax probe."""

    tool: str
    binary_path: str
    argv: List[str]
    env: Dict[str, str]
    resource_caps: Dict[str, int]
    invariants: Dict[str, Any]


FORBIDDEN_PROBE_ENV_KEYS = frozenset(
    {
        "CTAGS",
        "GOPROXY",
        "GOSUMDB",
        "GOTOOLCHAIN",
        "CGO_ENABLED",
        "GOCACHE",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "CLASSPATH",
        "PYTHONPATH",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
    }
)


class ProbeRegistry:
    """Enforces `skill/registry/probes.json` security profiles for external syntax tools."""

    def __init__(self, registry_dir: Optional[Path] = None) -> None:
        self.registry_dir = registry_dir
        try:
            self._registry = load_probe_registry(registry_dir)
        except RegistryUnregisteredError as exc:
            raise ProbeRefusedError(f"Invalid probe registry: {exc}", details=exc.details) from exc
        self._probes: Dict[str, Dict[str, Any]] = dict(self._registry.get("probes") or {})

    def list_tools(self) -> List[str]:
        return sorted(self._probes.keys())

    def get_profile(self, tool: str) -> Dict[str, Any]:
        cfg = self._probes.get(tool)
        if cfg is None:
            raise ProbeRefusedError(
                f"External syntax tool '{tool}' is not registered in probes.json; degrading to heuristic_regex",
                details={"tool": tool},
            )
        invariants = cfg.get("invariants") or {}
        for req in REQUIRED_PROBE_INVARIANTS:
            if not invariants.get(req):
                raise ProbeRefusedError(f"Probe '{tool}' violates invariant '{req}'")
        return cfg

    def build_probe(
        self,
        tool: str,
        files: Sequence[str],
        *,
        tmpdir: str,
        extra_args: Sequence[str] = (),
        extra_env: Optional[Dict[str, str]] = None,
        binary_override: Optional[str] = None,
    ) -> ProbeCommand:
        """Build exclusive argv/env for `tool`; rejects arbitrary flags, denied args, and env overrides."""
        cfg = self.get_profile(tool)

        if not isinstance(tmpdir, str) or not tmpdir.strip():
            raise ProbeRefusedError(f"Probe '{tool}' requires an explicit tmpdir for readonly_plus_tmpdir")
        if extra_args:
            raise ProbeRefusedError(
                f"Flag passthrough forbidden for probe '{tool}': rejected extra_args={list(extra_args)}",
                details={"tool": tool, "rejected_args": list(extra_args)},
            )
        if not files:
            raise ProbeRefusedError(f"Probe '{tool}' requires at least one target file")

        deny_prefixes = tuple(cfg.get("argv_deny") or ())
        clean_files: List[str] = []
        for fpath in files:
            s = str(fpath)
            if not s or s.startswith("-") or s.startswith("@"):
                raise ProbeRefusedError(
                    f"Rejected unsafe file argument '{s}' (option/argfile injection blocked)",
                    details={"tool": tool, "arg": s},
                )
            # Only match subcommand tokens when the file argument has no path separator or extension
            # (so real source filenames like `test_helper.go`, `build.go`, `run.go` are never blocked).
            base = os.path.basename(s)
            is_option_like = s.startswith("-") or s.startswith("@")
            is_bare_subcmd = ("/" not in s and "\\" not in s and "." not in base)
            for denied in deny_prefixes:
                if denied.startswith("-") or denied.startswith("@"):
                    if is_option_like and (s == denied or s.startswith(denied)):
                        raise ProbeRefusedError(
                            f"Rejected denied token '{s}' for probe '{tool}'",
                            details={"tool": tool, "arg": s},
                        )
                elif is_bare_subcmd and s == denied:
                    raise ProbeRefusedError(
                        f"Rejected denied subcommand token '{s}' for probe '{tool}'",
                        details={"tool": tool, "arg": s},
                    )
            clean_files.append(s)

        env_profile = cfg.get("env_profile") or {}
        allow_keys = set(env_profile.get("allow") or [])
        forced_set = {str(k): str(v).format(tmpdir=tmpdir) for k, v in (env_profile.get("set") or {}).items()}

        if extra_env:
            for k in extra_env:
                if k in FORBIDDEN_PROBE_ENV_KEYS or k in forced_set or k not in allow_keys:
                    raise ProbeRefusedError(
                        f"Forbidden environment variable '{k}' passed to probe '{tool}'",
                        details={"tool": tool, "env_key": k},
                    )

        sanitized_env: Dict[str, str] = {}
        for k in allow_keys:
            if k in os.environ and k not in FORBIDDEN_PROBE_ENV_KEYS:
                sanitized_env[k] = os.environ[k]
        if extra_env:
            for k, v in extra_env.items():
                sanitized_env[k] = str(v)
        sanitized_env["TMPDIR"] = tmpdir
        sanitized_env.update(forced_set)

        binary_path = binary_override
        if binary_path is None:
            for bname in cfg.get("binary_names") or [tool]:
                found = shutil.which(bname)
                if found:
                    binary_path = found
                    break
        if not binary_path:
            raise ProbeRefusedError(f"Binary for registered probe '{tool}' not installed in PATH")

        profile_args = [str(arg).format(tmpdir=tmpdir) for arg in (cfg.get("argv_profile") or [])]
        argv = [binary_path] + profile_args
        if tool == "universal-ctags":
            argv.append("--")
        argv.extend(clean_files)

        invariants = cfg["invariants"]
        caps = dict(invariants["resource_caps"])
        return ProbeCommand(
            tool=tool,
            binary_path=binary_path,
            argv=argv,
            env=sanitized_env,
            resource_caps=caps,
            invariants=dict(invariants),
        )


def probe_sqlite_runtime(timeout: int = 5) -> Dict[str, Any]:
    """Probe SQLite runtime version, WAL mode, and BEGIN IMMEDIATE out-of-process."""
    method = "python subprocess probe of sqlite3 runtime"
    script = (
        "import os, sqlite3, tempfile; "
        "d = tempfile.mkdtemp(prefix='pa-sq-'); "
        "p = os.path.join(d, 't.db'); "
        "c = sqlite3.connect(p); "
        "mode = c.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower(); "
        "c.execute('BEGIN IMMEDIATE'); c.execute('CREATE TABLE x(id INT)'); c.execute('COMMIT'); "
        "c.close(); "
        "import shutil; shutil.rmtree(d, ignore_errors=True); "
        "print(f'{sqlite3.sqlite_version}|{mode}')"
    )
    try:
        res = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
        )
        if res.returncode == 0 and "|" in res.stdout.strip():
            ver, mode = res.stdout.strip().split("|", 1)
            if mode == "wal":
                return make_feature(
                    FeatureState.ENFORCED,
                    method=method,
                    evidence=f"SQLite {ver} verified with WAL and BEGIN IMMEDIATE",
                )
            return make_feature(
                FeatureState.MITIGATED,
                method=method,
                evidence=f"SQLite {ver} journal_mode={mode}",
                reason=f"SQLite WAL unavailable (journal_mode={mode})",
            )
        return make_feature(
            FeatureState.UNKNOWN,
            method=method,
            reason=f"sqlite probe exited {res.returncode}: {res.stderr.strip()[:120]}",
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return make_feature(FeatureState.UNKNOWN, method=method, reason=f"sqlite probe error: {exc}")


def probe_syntax_tools(registry_dir: Optional[Path] = None, timeout: int = 5) -> Dict[str, Dict[str, Any]]:
    """Non-destructively inspect registered syntax frontends (ctags/javac/go_list) vs min_version."""
    reg = ProbeRegistry(registry_dir=registry_dir)
    results: Dict[str, Dict[str, Any]] = {}
    for tool in reg.list_tools():
        cfg = reg.get_profile(tool)
        min_ver_str = str(cfg.get("min_version") or "0.0.0")
        bnames = list(cfg.get("binary_names") or [tool])
        langs = ",".join(str(l) for l in (cfg.get("supported_languages") or []))
        found = next((shutil.which(b) for b in bnames if shutil.which(b)), None)
        if not found:
            results[tool] = make_feature(
                FeatureState.UNKNOWN,
                method=f"shutil.which({bnames!r}) + version >= {min_ver_str}",
                reason=f"{tool} not found in PATH; languages degrade to heuristic_regex",
            )
            continue
        ver_flag = "version" if tool == "go_list" else "--version"
        try:
            res = subprocess.run(
                [found, ver_flag],
                capture_output=True,
                text=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
            )
            out = (res.stdout or res.stderr or "").strip()
            if res.returncode != 0 or not out:
                results[tool] = make_feature(
                    FeatureState.UNKNOWN,
                    method=f"{found} {ver_flag}",
                    reason=f"version command exited {res.returncode}",
                )
                continue
            found_ver = _parse_version_tuple(out)
            min_ver = _parse_version_tuple(min_ver_str)
            # SDR21-022: tool version + registered language set land in the
            # run.json capability matrix (syntax_frontends) via `evidence`.
            evidence = f"{out.splitlines()[0][:160]}; languages={langs}"
            if found_ver >= min_ver:
                if tool == "universal-ctags":
                    results[tool] = make_feature(
                        FeatureState.ENFORCED,
                        method=f"{found} {ver_flag} (>= {min_ver_str})",
                        evidence=evidence,
                    )
                elif tool == "javac":
                    results[tool] = make_feature(
                        FeatureState.ENFORCED,
                        method=f"{found} {ver_flag} (>= {min_ver_str})",
                        evidence=f"{evidence}; parser=classfile-lnt",
                    )
                else:
                    # go list emits package/import metadata only (no per-function line
                    # boundaries); keep mitigated so slicing retains heuristic boundaries.
                    results[tool] = make_feature(
                        FeatureState.MITIGATED,
                        method=f"{found} {ver_flag} (>= {min_ver_str})",
                        evidence=f"{evidence}; parser=go-list-package-json",
                        reason=(
                            f"'{tool}' emits package/import metadata only (no per-function line boundaries); "
                            "degrades to heuristic_regex for slicing"
                        ),
                    )
            else:
                results[tool] = make_feature(
                    FeatureState.MITIGATED,
                    method=f"{found} {ver_flag} (>= {min_ver_str})",
                    evidence=evidence,
                    reason=f"version {found_ver} below minimum {min_ver}; degraded to heuristic_regex",
                )
        except (subprocess.TimeoutExpired, OSError) as exc:
            results[tool] = make_feature(
                FeatureState.UNKNOWN,
                method=f"{found} {ver_flag}",
                reason=f"syntax probe failed: {exc}",
            )
    return results


def _parse_probe_symbols(
    tool: str,
    stdout: str,
    *,
    workspace: Optional[str | Path] = None,
    input_files: Sequence[str] = (),
) -> List[Dict[str, Any]]:
    """Parse probe output into symbol records for the inventory call graph.

    - ``universal-ctags``: JSON lines ``{"name","path","line","end","kind",...}``
    - ``javac``: JVMS ``.class`` outputs with ``LineNumberTable`` under ``workspace``
    - ``go_list``: concatenated JSON package/import objects from ``go list -e -json``
    """
    if tool == "javac":
        if workspace is None:
            raise ProbeRefusedError("Probe 'javac' requires workspace path to parse generated .class files")
        return parse_javac_classes(workspace, input_files)
    if tool == "go_list":
        return parse_go_list_packages(stdout, input_files)
    if tool != "universal-ctags":
        raise ProbeRefusedError(
            f"No symbol parser registered for probe '{tool}'; refusing to pretend tool_assisted fidelity"
        )
    symbols: List[Dict[str, Any]] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict) or not obj.get("name") or not obj.get("path"):
            continue
        try:
            line_start = int(obj.get("line") or 0)
            line_end = int(obj.get("end") or line_start)
        except (TypeError, ValueError):
            continue
        if line_start <= 0:
            continue
        symbols.append({
            "path": str(obj["path"]),
            "symbol": str(obj["name"]),
            "line_start": line_start,
            "line_end": max(line_start, line_end),
            "kind": str(obj.get("kind") or "unknown"),
        })
    return symbols


def build_syntax_executor(
    registry_dir: Optional[Path] = None,
    *,
    tmpdir: Optional[str] = None,
    snapshot_root: Optional[str] = None,
) -> Callable[[str, List[str]], List[Dict[str, Any]]]:
    """Build the tool_assisted executor callable ``(tool, files) -> [symbol records]``.

    Enforces the registry profile exclusively (``ProbeRegistry.build_probe``),
    applies the profile's resource caps, and parses stdout into symbol
    records. Any profile refusal, non-zero exit, or unparsable output raises;
    the inventory layer converts that into an honest heuristic_regex
    degradation. This callable is created in ``hosts`` (the only package
    allowed to spawn probe subprocesses) and injected into ``inventory`` by
    ``app`` -- inventory itself never imports hosts (SD §3.3 DAG).
    """
    reg = ProbeRegistry(registry_dir=registry_dir)
    owns_workspace = tmpdir is None
    workspace = tmpdir or tempfile.mkdtemp(prefix="polyglot-syntax-probe-")

    def _execute(tool: str, files: List[str]) -> List[Dict[str, Any]]:
        if owns_workspace and not os.path.isdir(workspace):
            os.makedirs(workspace, exist_ok=True)
        call_workspace = tempfile.mkdtemp(prefix=f"{tool}-", dir=workspace)
        # Manifest paths are snapshot-relative; the probe subprocess runs with
        # cwd=call_workspace and could not read them unresolved (caught by the
        # STR21-011 fake-binary e2e: even real ctags would fail identically).
        resolved_files = [
            str(Path(snapshot_root) / f) if snapshot_root and not os.path.isabs(f) else f
            for f in files
        ]
        cmd = reg.build_probe(tool, resolved_files, tmpdir=call_workspace)
        caps = (cmd.invariants or {}).get("resource_caps") or {}
        timeout_s = int(caps.get("timeout_seconds") or 30)
        max_out = int(caps.get("max_output_bytes") or (16 * 1024 * 1024))
        max_mem_mb = int(caps.get("max_memory_mb") or 0)
        max_rss_kb = max_mem_mb * 1024 if max_mem_mb > 0 else 0
        launch_argv, launch_env = wrap_probe_command(
            tool,
            cmd.argv,
            cmd.env,
            max_memory_mb=max_mem_mb if max_mem_mb > 0 else None,
        )
        try:
            proc = subprocess.Popen(
                launch_argv,
                env=launch_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                cwd=call_workspace,
                start_new_session=True,
            )
        except OSError as exc:
            shutil.rmtree(call_workspace, ignore_errors=True)
            if owns_workspace:
                shutil.rmtree(workspace, ignore_errors=True)
            raise ProbeRefusedError(f"Probe '{tool}' failed to launch: {exc}") from exc

        # Stream stdout/stderr with hard caps (output bytes, wall timeout, and Linux VmRSS watchdog).
        out_chunks: List[bytes] = []
        err_chunks: List[bytes] = []
        out_len = 0
        err_len = 0
        err_cap = min(max_out, 65536)
        deadline = time.monotonic() + timeout_s
        sel = selectors.DefaultSelector()
        try:
            assert proc.stdout is not None and proc.stderr is not None
            sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
            sel.register(proc.stderr, selectors.EVENT_READ, "stderr")
            while sel.get_map():
                rem = deadline - time.monotonic()
                if rem <= 0:
                    kill_process_group(proc)
                    raise ProbeRefusedError(f"Probe '{tool}' exceeded resource cap timeout {timeout_s}s")
                if max_rss_kb > 0:
                    rss_kb = read_process_group_rss_kb(proc.pid)
                    if rss_kb is not None and rss_kb > max_rss_kb:
                        kill_process_group(proc)
                        raise ProbeRefusedError(
                            f"Probe '{tool}' exceeded resource cap max_memory_mb {max_mem_mb} MiB "
                            f"(rss={rss_kb // 1024} MiB)"
                        )
                poll_timeout = min(rem, 0.05) if max_rss_kb > 0 else rem
                for key, _ in sel.select(timeout=poll_timeout):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    if key.data == "stdout":
                        out_len += len(chunk)
                        if out_len > max_out:
                            kill_process_group(proc)
                            raise ProbeRefusedError(f"Probe '{tool}' output exceeded max_output_bytes cap")
                        out_chunks.append(chunk)
                    else:
                        if err_len < err_cap:
                            err_chunks.append(chunk[: err_cap - err_len])
                            err_len += len(chunk)
            proc.wait(timeout=max(0.1, deadline - time.monotonic()))
            stdout_bytes = b"".join(out_chunks)
            stderr_bytes = b"".join(err_chunks)
            if proc.returncode != 0:
                raise ProbeRefusedError(
                    f"Probe '{tool}' exited {proc.returncode}: {stderr_bytes[:200]!r}"
                )
            return _parse_probe_symbols(
                tool,
                stdout_bytes.decode("utf-8", errors="replace"),
                workspace=call_workspace,
                input_files=resolved_files,
            )
        except subprocess.TimeoutExpired as exc:
            kill_process_group(proc)
            raise ProbeRefusedError(f"Probe '{tool}' exceeded resource cap timeout {timeout_s}s") from exc
        finally:
            sel.close()
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()
            shutil.rmtree(call_workspace, ignore_errors=True)
            if owns_workspace:
                shutil.rmtree(workspace, ignore_errors=True)

    return _execute
