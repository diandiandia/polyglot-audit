"""In-session execution adapter routed through injected service protocol (zero `hosts -> app` import).

Aligned with SOFTWARE_DESIGN_V2_1.md §3.3, §4.6 and SWR21-016:
- Removes v1 `start_task()` (claims go straight from `claim` to `submit`).
- Exposes per-bucket `next_task(run_id, batch_size)` without exposing plaintext `claim_token`
  in stdout return objects (`0600 claim.json` lives on disk).
- Enforces active-lease guard before hot-switching an `in_session` run to `driver`.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Protocol

from auditkit.contracts.errors import StateError
from auditkit.hosts.probes import PROBE_LEVEL_AGGRESSIVE, probe_subagent_delegation

MODE_SUBAGENT = "subagent"
MODE_SEQUENTIAL_FALLBACK = "sequential_fallback"


class SessionServiceProtocol(Protocol):
    """Minimal service protocol keeping `hosts/` cleanly decoupled from `app/`."""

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
        usage: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        ...

    def status(self, run_id: str, *, run_dir: Optional[str] = None) -> Dict[str, Any]:
        ...


class InSessionAdapter:
    """Coordinates in-session execution through an injected AuditService facade."""

    def __init__(
        self,
        service: SessionServiceProtocol,
        run_dir: str,
        supports_subagents: Optional[bool] = None,
    ) -> None:
        self.service = service
        self.run_dir = run_dir
        if supports_subagents is None:
            self._supports_subagents: Optional[bool] = None
            self._mode = MODE_SEQUENTIAL_FALLBACK
        elif supports_subagents:
            self._supports_subagents = True
            self._mode = MODE_SUBAGENT
        else:
            self._supports_subagents = False
            self._mode = MODE_SEQUENTIAL_FALLBACK

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def supports_subagents(self) -> Optional[bool]:
        return self._supports_subagents

    def probe_delegation(
        self,
        delegate_fn: Optional[Callable[[str], Any]] = None,
        probe_level: str = "conservative",
    ) -> Dict[str, Any]:
        feature = probe_subagent_delegation(delegate_fn, probe_level=probe_level)
        if (
            probe_level == PROBE_LEVEL_AGGRESSIVE
            and delegate_fn is not None
            and feature.get("state") == "enforced"
        ):
            self._supports_subagents = True
            self._mode = MODE_SUBAGENT
        elif probe_level == PROBE_LEVEL_AGGRESSIVE and delegate_fn is not None:
            self._supports_subagents = False
            self._mode = MODE_SEQUENTIAL_FALLBACK
        return feature

    def next_task(self, run_id: str, batch_size: int = 1) -> List[Dict[str, Any]]:
        """Claim next per-bucket tasks cleanly without returning plaintext claim tokens."""
        return self.service.next_batch(run_id, int(batch_size), run_dir=self.run_dir)

    def offer(self, run_id: str, batch_size: int = 1) -> List[Dict[str, Any]]:
        """Alias per SD §4.6 returning token-free task offers (`0600` claim.json on disk)."""
        return self.next_task(run_id, batch_size=batch_size)

    def submit_task(
        self,
        run_id: str,
        attempt_id: str,
        worker_result: Any,
        *,
        dry_run: bool = False,
        claim_token: Optional[str] = None,
        usage: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        return self.service.submit(
            run_id,
            attempt_id,
            worker_result,
            run_dir=self.run_dir,
            dry_run=dry_run,
            claim_token=claim_token,
            usage=usage,
        )

    def assert_can_switch_to_driver(self, run_id: str) -> None:
        """Prevent hot-switching to `driver` while active `in_session` leases are unsettled."""
        st = self.service.status(run_id, run_dir=self.run_dir)
        in_flight = int(st.get("in_flight_leases", st.get("in_flight", 0)))
        if in_flight > 0:
            raise StateError(
                f"Cannot switch run '{run_id}' to driver while {in_flight} in-session claim lease(s) remain active",
                details={"run_id": run_id, "in_flight_leases": in_flight},
            )


