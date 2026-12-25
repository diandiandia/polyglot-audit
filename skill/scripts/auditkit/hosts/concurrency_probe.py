"""Host concurrency-ceiling probe (`RUN-LESSONS sf-010`).

A real-target wave lost 42 dispatches to consecutive provider 429s before the
outage breaker paused the run at a fixed ``--concurrency 6``: discovering the
sustainable parallel-dispatch level through full worker tasks is the most
expensive way possible. This probe finds the ceiling with trivial prompts
BEFORE the dispatch loop starts, and the driver seeds the AIMD
``ConcurrencyController`` with the result (initial = ceiling x safety factor,
maximum = ceiling) so AIMD keeps adapting within proven limits.

Design constraints:
- Calls the driver adapter's ``_execute_once`` directly: probe outcomes must
  NOT increment the adapter's circuit-breaker counters (a throttled probe is
  telemetry, not a host outage verdict).
- Only host-level outcomes matter: auth failure, provider rate limit (429),
  and timeout are limit signals; local failures (spawn/IO error, format/parse
  problem) never prove usable concurrency and mark the level not-ok.
- Escalating ladder with a latency-saturation guard: a level whose median
  latency exceeds ``latency_ratio`` x the level-1 baseline is treated as
  saturated even without hard failures.
- The optimal level is conservative: ``effective = max(1, min(cap, floor(
  ceiling x safety_factor)))`` -- probe traffic is far lighter than real
  worker traffic, so the raw ceiling overstates what heavy packets sustain.

Requirement traceability: SWR21-026 / SDR21-055 / STR21-128 (design basis
SD §3.2 四/3, SWD §4.6).
"""

from __future__ import annotations

import concurrent.futures
import math
import statistics
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from auditkit.contracts.errors import HostAuthError
from auditkit.hosts.errors import TerminationUncertainError
from auditkit.hosts.retry import (
    CATEGORY_FORMAT,
    CATEGORY_RATE_LIMIT,
    CATEGORY_TIMEOUT,
)

PROBE_PROMPT = "Reply with the single word OK"
PROBE_TIMEOUT_SECONDS = 90
LATENCY_SATURATION_RATIO = 3.0
SAFETY_FACTOR = 0.75
PROBE_CACHE_TTL_SECONDS = 3600

SUCCESS = "success"
FAIL_AUTH = "auth"
FAIL_RATE = "rate"
FAIL_TIMEOUT = "timeout"
FAIL_UNCERTAIN = "uncertain"
FAIL_ERROR = "error"

# A probe outcome is a LIMIT signal when the host actively refused or could not
# complete in time; local/format failures are classified as FAIL_ERROR (not ok).
LIMIT_KINDS = (FAIL_AUTH, FAIL_RATE, FAIL_TIMEOUT, FAIL_UNCERTAIN)


def classify_probe_outcome(exc: Optional[BaseException]) -> str:
    """Map one probe call outcome to a host-level classification."""
    if exc is None:
        return SUCCESS
    if isinstance(exc, HostAuthError):
        return FAIL_AUTH
    if isinstance(exc, TerminationUncertainError):
        return FAIL_UNCERTAIN
    category = getattr(exc, "category", None)
    if category == CATEGORY_RATE_LIMIT:
        return FAIL_RATE
    if category == CATEGORY_TIMEOUT:
        return FAIL_TIMEOUT
    if category == CATEGORY_FORMAT:
        # Format/parse failures do not prove usable concurrency (SD §3.2 四/4, SWD §4.6).
        return FAIL_ERROR
    return FAIL_ERROR


def probe_concurrency_limit(
    adapter: Any,
    *,
    requested_cap: int = 8,
    probe_timeout: int = PROBE_TIMEOUT_SECONDS,
    latency_ratio: float = LATENCY_SATURATION_RATIO,
    safety_factor: float = SAFETY_FACTOR,
    executor_factory: Optional[Callable[[int], Any]] = None,
    run_level_fn: Optional[Callable[[int], Dict[str, Any]]] = None,
    soak_rounds: int = 2,
) -> Dict[str, Any]:
    """Escalating-ladder probe of the host's sustainable parallel level.

    Returns a JSON-friendly summary dict: ``ceiling`` is the highest fully
    successful level, ``effective`` the conservative operating level, and
    ``stop_reason`` why escalation stopped (``baseline_failed``,
    ``limit_hit:<kinds>``, ``latency_saturation``, ``local_failure:<kinds>``,
    or ``requested_reached``).
    """
    if requested_cap < 1:
        raise ValueError("requested_cap must be >= 1")
    if not 0 < safety_factor <= 1:
        raise ValueError("safety_factor must be in (0, 1]")

    if run_level_fn is None:
        pool_factory = executor_factory or (
            lambda n: concurrent.futures.ThreadPoolExecutor(max_workers=n)
        )

        def run_level_fn(n: int) -> Dict[str, Any]:  # noqa: F811 - closure
            with pool_factory(n) as pool:
                results = [pool.submit(_probe_one, adapter, probe_timeout) for _ in range(n)]
                outcomes = [f.result() for f in results]
            latencies = [o["latency"] for o in outcomes]
            kinds = [o["kind"] for o in outcomes]
            # A LOCAL failure (spawn/IO error, format problem) never proves
            # usable concurrency: it neither demonstrates the host answered
            # nor bounds it, so the level is not-ok and the ladder stops
            # honestly (baseline local failure => ceiling 0 => caller clamps
            # to 1 with `baseline_failed` disclosed).
            unproven = LIMIT_KINDS + (FAIL_ERROR,)
            return {
                "n": n,
                "ok": not any(k in unproven for k in kinds),
                "kinds": kinds,
                "latency_median": statistics.median(latencies) if latencies else 0.0,
            }

    levels: List[Dict[str, Any]] = []
    baseline = run_level_fn(1)
    levels.append(baseline)
    baseline_latency = max(baseline["latency_median"], 0.001)

    if not baseline["ok"]:
        s = _summary(
            levels, ceiling=0, stop_reason="baseline_failed",
            requested_cap=requested_cap, probe_timeout=probe_timeout,
            latency_ratio=latency_ratio, safety_factor=safety_factor,
            adapter=adapter,
        )
        s["soak"] = None
        return s

    ladder: List[int] = []
    n = 2
    while n <= requested_cap:
        ladder.append(n)
        n *= 2
    if requested_cap > 1 and (not ladder or ladder[-1] != requested_cap):
        ladder.append(requested_cap)

    ceiling = 1
    stop_reason = "requested_reached"
    for n in ladder:
        level = run_level_fn(n)
        levels.append(level)
        limit_kinds = [k for k in level["kinds"] if k in LIMIT_KINDS]
        if limit_kinds:
            ceiling = max(1, ceiling)
            stop_reason = f"limit_hit:{'+'.join(sorted(set(limit_kinds)))}"
            break
        # 2026-12-12 review: EVERY level's `ok` is checked, not just the
        # baseline. A level whose calls fail LOCALLY (spawn/IO/format errors)
        # proves nothing about usable concurrency at that level — treating it
        # as success let a ladder of "1 ok, 2/4/8 all local-fail" return
        # ceiling 8. The ceiling stays at the last FULLY SUCCESSFUL level and
        # the local failure is disclosed.
        if not level["ok"]:
            local_kinds = sorted(set(k for k in level["kinds"] if k not in LIMIT_KINDS))
            stop_reason = "local_failure:" + ("+".join(local_kinds) if local_kinds else "unknown")
            break
        if level["latency_median"] > baseline_latency * latency_ratio:
            ceiling = max(1, ceiling)
            stop_reason = "latency_saturation"
            break
        ceiling = n

    # RUN-LESSONS 4run L9: the ladder pulses passed at level N while a REAL
    # campaign's sustained load hit account rate limits at the same level —
    # short bursts do not exercise sustained throughput. Soak at the winning
    # level: repeated rounds at `ceiling` width; any rate-limit signal demotes
    # the ceiling to ceil(ceiling / 2) and is disclosed instead of silently passing.
    soak: Dict[str, Any] = {"rounds": 0, "kinds": [], "demoted": False}
    if ceiling >= 2 and soak_rounds > 0:
        for _ in range(int(soak_rounds)):
            level = run_level_fn(ceiling)
            soak["rounds"] += 1
            soak_kinds = sorted(set(k for k in level["kinds"] if k in LIMIT_KINDS))
            if soak_kinds:
                soak["kinds"] = sorted(set(soak["kinds"]) | set(soak_kinds))
                soak["demoted"] = True
                ceiling = max(1, math.ceil(ceiling / 2))
                if "rate" in soak_kinds or "rate_limited" in soak_kinds or "rate_limit" in soak_kinds:
                    stop_reason = "sustained_rate_limited"
                else:
                    stop_reason = f"sustained_{soak_kinds[0]}"
                break
            if not level.get("ok", True):
                err_kinds = sorted(set(k for k in level.get("kinds") or ["local_failure"]))
                soak["kinds"] = sorted(set(soak["kinds"]) | set(err_kinds))
                soak["demoted"] = True
                ceiling = max(1, math.ceil(ceiling / 2))
                stop_reason = f"sustained_local_failure:{','.join(err_kinds)}"
                break

    summary = _summary(
        levels, ceiling=ceiling, stop_reason=stop_reason,
        requested_cap=requested_cap, probe_timeout=probe_timeout,
        latency_ratio=latency_ratio, safety_factor=safety_factor,
        adapter=adapter,
    )
    summary["soak"] = soak
    return summary


def _probe_one(adapter: Any, probe_timeout: int) -> Dict[str, Any]:
    start = time.monotonic()
    exc: Optional[BaseException] = None
    try:
        adapter._execute_once(PROBE_PROMPT, None, probe_timeout)
    except Exception as e:  # noqa: BLE001 - probe classifies everything
        exc = e
    return {
        "kind": classify_probe_outcome(exc),
        "latency": time.monotonic() - start,
    }


def _summary(
    levels: List[Dict[str, Any]],
    *,
    ceiling: int,
    stop_reason: str,
    requested_cap: int,
    probe_timeout: int,
    latency_ratio: float,
    safety_factor: float,
    adapter: Any = None,
) -> Dict[str, Any]:
    effective = max(1, min(requested_cap, int(ceiling * safety_factor)))
    return {
        "ceiling": ceiling,
        "effective": effective,
        "stop_reason": stop_reason,
        "requested_cap": requested_cap,
        "probe_timeout": probe_timeout,
        "latency_ratio": latency_ratio,
        "safety_factor": safety_factor,
        "levels": [
            {k: v for k, v in lv.items() if k in ("n", "ok", "latency_median")}
            for lv in levels
        ],
        "probed_at": datetime.now(timezone.utc).isoformat(),
        "adapter": type(adapter).__name__ if adapter is not None else "none",
    }
