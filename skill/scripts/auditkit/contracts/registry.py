"""Machine-readable registry loaders and CI enforcement helpers.

Implements SWR21-003 and SOFTWARE_DESIGN_V2_1.md §3.3 / §6:
- Enforces the 8 authoritative JSON Schemas under `skill/schemas/`.
- Enforces the locked 16 standard domain events (redline <= 16), 11 run states,
  and 24 valid state transitions under `skill/registry/events.json`.
- Enforces registered security-profiled syntax probes (`universal-ctags`,
  `javac`, `go_list`) and their 4 invariants under `skill/registry/probes.json`.
- Rejects unregistered schemas, events, probes, or disallowed flags with
  `RegistryUnregisteredError`.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from auditkit.contracts.errors import RegistryUnregisteredError
from auditkit.contracts.schema_validator import (
    AUTHORITATIVE_SCHEMA_NAMES,
    load_schema,
)

DEFAULT_SKILL_DIR: Path = Path(__file__).resolve().parents[3]
DEFAULT_REGISTRY_DIR: Path = DEFAULT_SKILL_DIR / "registry"

REQUIRED_PROBE_INVARIANTS: Tuple[str, ...] = (
    "no_target_exec",
    "no_network",
    "readonly_plus_tmpdir",
    "resource_caps",
)

EXPECTED_STANDARD_EVENTS: Tuple[str, ...] = (
    "run_prepared",
    "run_state_changed",
    "budget_adjusted",
    "task_enqueued",
    "attempt_claimed",
    "attempt_submitted",
    "attempt_failed",
    "attempt_released",
    "recon_guard_recorded",
    "analysis_gap_recorded",
    "half_chain_recorded",
    "chain_connected",
    "finding_adjudicated",
    "rating_adjusted",
    "artifact_published",
    "gate_evaluated",
)


def _read_registry_json(filename: str, registry_dir: Optional[Path] = None) -> Dict[str, Any]:
    reg_dir = Path(registry_dir) if registry_dir is not None else DEFAULT_REGISTRY_DIR
    path = reg_dir / filename
    if not path.is_file():
        raise RegistryUnregisteredError(f"Missing registry file: {path}", details={"path": str(path)})
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RegistryUnregisteredError(f"Malformed registry file '{path}': {exc}") from exc
    if not isinstance(data, dict):
        raise RegistryUnregisteredError(f"Registry file '{path}' must decode to a JSON object")
    return data


def load_schema_registry(registry_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Load `skill/registry/schemas.json` and enforce the `<= 8` schema limit."""
    data = _read_registry_json("schemas.json", registry_dir)
    schemas = data.get("schemas")
    max_schemas = int(data.get("max_schemas", 8))
    if not isinstance(schemas, dict) or len(schemas) > 8 or max_schemas > 8:
        raise RegistryUnregisteredError(
            f"Schema registry exceeds hard limit of 8 schemas (got {len(schemas) if isinstance(schemas, dict) else 'invalid'})"
        )
    return data


def load_event_registry(registry_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Load `skill/registry/events.json` and enforce the `<= 16` event limit."""
    data = _read_registry_json("events.json", registry_dir)
    events = data.get("events")
    max_events = int(data.get("max_events", 16))
    if not isinstance(events, dict) or len(events) > 16 or max_events > 16:
        raise RegistryUnregisteredError(
            f"Event registry violates <= 16 limit (got {len(events) if isinstance(events, dict) else 'invalid'})"
        )
    return data


def load_probe_registry(registry_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Load `skill/registry/probes.json` and verify mandatory four security invariants."""
    data = _read_registry_json("probes.json", registry_dir)
    probes = data.get("probes")
    if not isinstance(probes, dict) or not probes:
        raise RegistryUnregisteredError("Probe registry has no registered probes")
    for probe_name, cfg in probes.items():
        if not isinstance(cfg, dict):
            raise RegistryUnregisteredError(f"Probe '{probe_name}' entry must be an object")
        invs = cfg.get("invariants")
        if not isinstance(invs, dict):
            raise RegistryUnregisteredError(f"Probe '{probe_name}' missing 'invariants'")
        for req_inv in REQUIRED_PROBE_INVARIANTS:
            if not invs.get(req_inv):
                raise RegistryUnregisteredError(
                    f"Probe '{probe_name}' missing mandatory invariant '{req_inv}'"
                )
        caps = invs.get("resource_caps")
        if (
            not isinstance(caps, dict)
            or not all(
                isinstance(caps.get(k), int) and not isinstance(caps.get(k), bool) and caps[k] > 0
                for k in ("timeout_seconds", "max_memory_mb", "max_output_bytes")
            )
        ):
            raise RegistryUnregisteredError(
                f"Probe '{probe_name}' must declare positive integer timeout_seconds/max_memory_mb/max_output_bytes in resource_caps"
            )
        if not isinstance(cfg.get("argv_profile"), list) or not isinstance(cfg.get("argv_deny"), list):
            raise RegistryUnregisteredError(f"Probe '{probe_name}' must declare argv_profile and argv_deny lists")
        if not isinstance(cfg.get("env_profile"), dict):
            raise RegistryUnregisteredError(f"Probe '{probe_name}' must declare env_profile object")
    return data


def assert_registered_schema(name: str, registry_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Verify `name` is an officially registered schema entry and return its metadata."""
    reg = load_schema_registry(registry_dir)
    short = name[:-12] if name.endswith(".schema.json") else name
    entry = reg["schemas"].get(short)
    if entry is None:
        raise RegistryUnregisteredError(
            f"Unregistered schema '{name}'",
            details={"schema": name, "registered": sorted(reg["schemas"].keys())},
        )
    return entry


def assert_registered_event(
    event_type: str,
    payload: Optional[Dict[str, Any]] = None,
    registry_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Verify `event_type` is one of the registered domain events (and optional payload keys)."""
    reg = load_event_registry(registry_dir)
    entry = reg["events"].get(event_type)
    if entry is None:
        max_events = int(reg.get("max_events", 16))
        raise RegistryUnregisteredError(
            f"Unregistered event type '{event_type}' (registered: {len(reg['events'])}/{max_events})",
            details={"event_type": event_type},
        )
    if payload is not None:
        req_keys = entry.get("required_payload") or []
        missing = [k for k in req_keys if k not in payload]
        if missing:
            raise RegistryUnregisteredError(
                f"Event '{event_type}' missing required payload fields {missing}",
                details={"event_type": event_type, "missing": missing},
            )
    return entry


def assert_registered_probe(tool_name: str, registry_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Verify external probe tool is registered with a valid security profile."""
    reg = load_probe_registry(registry_dir)
    entry = reg["probes"].get(tool_name)
    if entry is None:
        raise RegistryUnregisteredError(
            f"Unregistered external probe tool '{tool_name}'",
            details={"tool": tool_name, "registered": sorted(reg["probes"].keys())},
        )
    return entry


def get_allowed_state_transitions(registry_dir: Optional[Path] = None) -> Set[Tuple[str, str]]:
    """Return the locked `(from_state, to_state)` transitions set from `events.json`."""
    reg = load_event_registry(registry_dir)
    transitions = reg.get("state_transitions") or []
    return {(str(item["from"]), str(item["to"])) for item in transitions}


def scan_literal_events_in_code(scripts_root: Path) -> List[str]:
    """Statically scan Python ASTs under `scripts_root` for literal `append_event(..., '...')` types."""
    found: List[str] = []
    for py_file in sorted(scripts_root.rglob("*.py")):
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = ""
                if isinstance(node.func, ast.Attribute):
                    func_name = node.func.attr
                elif isinstance(node.func, ast.Name):
                    func_name = node.func.id
                if func_name == "append_event":
                    # Support positional (run_id, event_type, ...) or keyword event_type="..."
                    ev_node: Optional[ast.AST] = None
                    for kw in node.keywords:
                        if kw.arg == "event_type":
                            ev_node = kw.value
                            break
                    if ev_node is None and len(node.args) >= 2:
                        ev_node = node.args[1]
                    if isinstance(ev_node, ast.Constant) and isinstance(ev_node.value, str):
                        found.append(ev_node.value)
    return sorted(set(found))


def verify_registry_integrity(
    skill_dir: Optional[Path] = None,
    *,
    check_code_events: bool = False,
) -> Dict[str, Any]:
    """Run CI-grade consistency checks across schemas/, registry/, and optionally source code events."""
    root = Path(skill_dir) if skill_dir is not None else DEFAULT_SKILL_DIR
    schemas_dir = root / "schemas"
    reg_dir = root / "registry"

    schema_reg = load_schema_registry(reg_dir)
    event_reg = load_event_registry(reg_dir)
    probe_reg = load_probe_registry(reg_dir)

    disk_files = sorted(p.name for p in schemas_dir.glob("*.schema.json"))
    expected_files = sorted(f"{name}.schema.json" for name in AUTHORITATIVE_SCHEMA_NAMES)
    if disk_files != expected_files:
        raise RegistryUnregisteredError(
            f"skill/schemas must contain exactly the 8 authoritative schemas {expected_files}, found {disk_files}"
        )

    reg_files = sorted(entry["file"] for entry in schema_reg["schemas"].values())
    if reg_files != expected_files:
        raise RegistryUnregisteredError(
            f"schemas.json entries {reg_files} do not match expected {expected_files}"
        )
    for name in AUTHORITATIVE_SCHEMA_NAMES:
        load_schema(name, schemas_dir=schemas_dir)

    events_map = event_reg["events"]
    if tuple(events_map.keys()) != EXPECTED_STANDARD_EVENTS and set(events_map.keys()) != set(EXPECTED_STANDARD_EVENTS):
        raise RegistryUnregisteredError(
            f"events.json must define exact {len(EXPECTED_STANDARD_EVENTS)} standard events, got {sorted(events_map.keys())}"
        )
    states = event_reg.get("allowed_states") or []
    transitions = event_reg.get("state_transitions") or []
    if len(states) != 11:
        raise RegistryUnregisteredError(f"Expected 11 run states, got {len(states)}")
    if len(transitions) != 24:
        # 23 -> 24 (2026-12-10): `incomplete -> active` -- the patch-holes
        # consumption path (SDR21-057/SWR21-028/STR21-130 five-layer batch).
        raise RegistryUnregisteredError(f"Expected 24 state transitions, got {len(transitions)}")

    if check_code_events:
        scripts_dir = root / "scripts"
        registered_events: Iterable[str] = events_map.keys()
        for literal_ev in scan_literal_events_in_code(scripts_dir):
            if literal_ev not in registered_events:
                raise RegistryUnregisteredError(
                    f"Unregistered literal domain event '{literal_ev}' found in source code"
                )

    return {
        "schema_count": len(disk_files),
        "event_count": len(events_map),
        "state_count": len(states),
        "transition_count": len(transitions),
        "probe_count": len(probe_reg["probes"]),
    }
