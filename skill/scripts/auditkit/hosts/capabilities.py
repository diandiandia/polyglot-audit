"""Capability representation, feature matrix, and safety policy enforcement.

Aligned with SOFTWARE_DESIGN_V2_1.md §4.6 and SWR21-014:
- Tracks host and runtime capabilities with three states: `enforced`, `mitigated`, `unknown`.
- Never falsely claims token/cost hard limits or MCP OS sandboxing.
- Requires explicit user approval when OS isolation is not enforced.
- Detects CLI version upgrades requiring re-probing (`needs_reprobe`).
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, List, Optional

from auditkit.contracts.errors import SafetyApprovalRequiredError


class FeatureState:
    ENFORCED = "enforced"
    MITIGATED = "mitigated"
    NOT_ENFORCED = "mitigated"
    UNKNOWN = "unknown"


class Capability:
    """Represents detected environment and host adapter capability."""

    def __init__(
        self,
        adapter: str,
        adapter_version: str,
        features: Optional[Dict[str, Dict[str, Any]]] = None,
        checked_at: Optional[str] = None,
        mcp_non_sandbox_disclosed: Optional[bool] = None,
    ) -> None:
        self.adapter = adapter
        self.adapter_version = adapter_version
        self.checked_at = checked_at or datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.mcp_non_sandbox_disclosed = (
            mcp_non_sandbox_disclosed if mcp_non_sandbox_disclosed is not None else (adapter == "in_session")
        )
        self.features = features or {
            "structured_output": {"state": FeatureState.UNKNOWN, "reason": "Not probed in offline run"},
            "headless_cli": {"state": FeatureState.UNKNOWN, "reason": "Requires active probe"},
            "filesystem_isolation": {
                "state": FeatureState.MITIGATED,
                "reason": "Host prompts and three-root path checks do not replace OS sandbox",
            },
            "network_isolation": {"state": FeatureState.UNKNOWN, "reason": "Host network policy unprobed"},
            "execution_isolation": {
                "state": FeatureState.MITIGATED,
                "reason": "Target execution prohibited except S4 explicit OS sandbox",
            },
            "hard_token_budget": {"state": FeatureState.UNKNOWN, "reason": "Upstream token hard limits unverified"},
        }

    def to_dict(self) -> Dict[str, Any]:
        """Serialize capability card to match `run_state.schema.json` `$defs/capability`."""
        data: Dict[str, Any] = {
            "adapter": self.adapter,
            "adapter_version": self.adapter_version,
            "checked_at": self.checked_at,
            "features": self.features,
        }
        if self.mcp_non_sandbox_disclosed:
            data["mcp_non_sandbox_disclosed"] = True
        return data

    def verify_safety_policy(self, safety_acceptance: Dict[str, Any]) -> None:
        """Require explicit user approval when OS-level sandbox isolation is not enforced."""
        user_approved = bool(safety_acceptance.get("user_approved", False))
        fs_state = self.features.get("filesystem_isolation", {}).get("state")
        exec_state = self.features.get("execution_isolation", {}).get("state")
        net_state = self.features.get("network_isolation", {}).get("state")

        requires_approval = (
            fs_state != FeatureState.ENFORCED
            or exec_state != FeatureState.ENFORCED
            or net_state != FeatureState.ENFORCED
        )
        if requires_approval and not user_approved:
            raise SafetyApprovalRequiredError(
                "Host environment does not enforce OS-level sandbox isolation (filesystem, execution, network). "
                "Explicit user approval is required in safety_acceptance.user_approved to proceed.",
                details={
                    "filesystem_isolation": fs_state,
                    "execution_isolation": exec_state,
                    "network_isolation": net_state,
                },
            )


def needs_reprobe(
    previous_caps: Dict[str, Dict[str, Any]],
    current_versions: Dict[str, str],
) -> List[str]:
    """Return adapter names whose CLI version changed since last probe, requiring re-probing."""
    stale_adapters: List[str] = []
    for adapter, new_ver in current_versions.items():
        prev = previous_caps.get(adapter)
        if not isinstance(prev, dict):
            stale_adapters.append(adapter)
            continue
        prev_ver = str(prev.get("adapter_version") or "unknown")
        if prev_ver != str(new_ver):
            stale_adapters.append(adapter)
    return sorted(stale_adapters)
