"""Retry primitives shared by host driver adapters.

Implements DSR-029 / DSR-064:
- compute_backoff_delay: pure exponential backoff function with cap.
- classify_exit_failure: maps exit code + stderr/stdout onto failure categories
  (rate_limit / auth_error / timeout / other) with retryability.
- extract_usage / locate_usage_block: pull a usage block out of a structured
  worker result. The search is generalized (O-02, run lessons): real host
  CLIs report token telemetry at different places in their JSON output — a
  top-level ``usage`` object, a ``meta``/``telemetry`` envelope, or another
  nested object — so the block is located ANYWHERE in the payload, matched
  case-insensitively against a table of common token-counter field aliases
  (input/prompt/completion/output/total/cache/reasoning tokens). A block is
  never fabricated: a payload without usage-shaped data yields None and the
  caller reports usage as unavailable with that honest reason (SR-020).
- build_usage_envelope: maps the located block onto the usage.schema
  semantics (schema_version / attempt_id / dimension / availability / value
  / unit / source) shared by both driver adapters.

Adapters never retry infinitely: they call compute_backoff_delay with the
attempt number and bound the retry count explicitly (max_retries default 2).
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2
# 设计依据: docs/design/archive/SOFTWARE_DESIGN.md
# SWR-019  预算/重试约束：限流退避可配置、有限重试，不可控维度诚实降级
#   绑定实现: DSR-064
# 状态以统一测试结论为准；未实测能力保持 unknown（设计原则 8：能观测的不靠声明）。
#

from __future__ import annotations
from typing import Any, Dict, List, Optional, Tuple

# Failure categories produced by classify_exit_failure (DSR-029).
CATEGORY_RATE_LIMIT = "rate_limit"
CATEGORY_AUTH_ERROR = "auth_error"
CATEGORY_TIMEOUT = "timeout"
CATEGORY_OTHER = "other"
# Adapter-level category (not produced by classify_exit_failure): the worker
# exited successfully but its output was not parseable contract JSON. Retryable
# within the existing attempt/generation caps (DA-13 bounded format retry).
CATEGORY_FORMAT = "format"

# stderr (lowercased) substrings treated as rate limiting / auth failure.
# Channel separation (live-run lesson, 2026-12-06): stdout carries the WORKER'S
# audit content, not host diagnostics -- bare generic tokens ("auth", "403",
# "forbidden", "login", "credential") occur constantly in security-audit
# findings, so a non-zero exit whose output merely quotes them was
# misclassified as a fatal auth error and tripped the circuit breaker.
# Host-specific phrases stay searchable on both streams; generic tokens only
# count on stderr (the host's own channel). The real host 429 shape is
# "Request rejected (429)" -- the parenthesized "(429)" and "request rejected"
# forms are matched (a bare "429" would false-positive on line references;
# the authoritative bare signal remains the exit code itself).
_RATE_LIMIT_PATTERNS = ("rate limit", "rate_limit", "ratelimit", "too many requests", "quota", "overloaded", "(429)", "request rejected")
_AUTH_PATTERNS = ("invalid api key", "authentication error", "authentication failure", "please run /login", "not logged in", "credit balance")
_AUTH_PATTERNS_STDERR_ONLY = ("auth", "unauthorized", "401", "403", "api key", "login", "logged in", "logged out", "credential", "forbidden")
_TIMEOUT_PATTERNS = ("timed out", "timeout", "deadline exceeded")


def compute_backoff_delay(attempt: int, base: float = 0.5, max_delay: float = 30.0) -> float:
    """Return the exponential backoff delay in seconds for a retry attempt.

    attempt is 1-based (first retry uses base * 2**0). The result is capped at
    max_delay. Pure function: no I/O, no clock, no state.
    Requirements: SWR-019(有限退避) / DSR-064(限流退避)
    """
    if attempt < 1:
        attempt = 1
    # Bound the exponent before exponentiation: callers may pass a
    # cumulative failure counter rather than a per-task retry index, and
    # ``2 ** 1000`` overflows float conversion and kills the worker thread.
    # max_delay caps the result anyway, so clamping the exponent changes
    # nothing about the reachable schedule.
    delay = base * (2 ** min(attempt - 1, 16))
    if delay > max_delay:
        delay = max_delay
    return delay


def classify_exit_failure(stderr: str, return_code: int, stdout: str = "") -> Tuple[str, bool]:
    """Classify a non-zero CLI exit into (category, retryable).

    Categories follow DSR-029: rate_limit and timeout are retryable,
    auth_error is not, other is retryable only when evidence-free.

    Evidence rule (channel-aware): stderr is the host's own diagnostic
    channel, so any signature there counts. stdout carries the worker's audit
    content -- security findings quote "auth"/"403"/"forbidden"/"login"
    constantly, so only the high-specificity host phrases in
    ``_AUTH_PATTERNS`` count on stdout; generic tokens there are worker
    content, not diagnostics. An exit with no diagnostic evidence at all
    defaults to retryable: a non-retryable verdict permanently quarantines an
    audit unit, while a retry costs minutes; absence of evidence of permanence
    is not evidence of permanence. Unrecognized-but-present evidence on the
    HOST channel (stderr) stays non-retryable: something specific went wrong
    and a blind retry would likely repeat it.

    Requirements: SWR-023(support) / DSR-029(退出分类), DSR-064(类别互异)
    """
    stderr_l = (stderr or "").lower()
    stdout_l = (stdout or "").lower()
    both = f"{stderr_l}\n{stdout_l}"
    # Scope rate-limit and timeout detection to the diagnostic channel (stderr)
    # unless stderr is empty, so report body words in stdout do not false-trigger.
    diag = stderr_l if stderr_l.strip() else stdout_l
    if any(p in diag for p in _RATE_LIMIT_PATTERNS):
        return CATEGORY_RATE_LIMIT, True
    if any(p in both for p in _AUTH_PATTERNS):
        return CATEGORY_AUTH_ERROR, False
    if any(p in stderr_l for p in _AUTH_PATTERNS_STDERR_ONLY):
        return CATEGORY_AUTH_ERROR, False
    if any(p in diag for p in _TIMEOUT_PATTERNS):
        return CATEGORY_TIMEOUT, True
    if return_code in (429,):
        return CATEGORY_RATE_LIMIT, True
    if not (stderr or "").strip():
        # No host-channel diagnostic at all; stdout is worker content.
        return CATEGORY_OTHER, True
    return CATEGORY_OTHER, False


def backoff_delay_for_failure(
    attempt: int,
    category: Optional[str],
    base: float = 0.5,
    max_delay: float = 30.0,
    rate_base: float = 30.0,
    rate_max_delay: float = 120.0,
) -> float:
    """Return the retry backoff seconds for a failure of ``category``.

    Provider rate-limit windows are typically minute-scale; the generic
    exponential schedule (sub-second to seconds) would spend every retry
    inside the window. Rate-limit retries therefore use a minute-scale
    schedule. Pure function: no I/O, no clock, no state.
    Requirements: SWR-019(有限退避) / DSR-064(限流退避)
    """
    if category == CATEGORY_RATE_LIMIT:
        return compute_backoff_delay(attempt, rate_base, rate_max_delay)
    return compute_backoff_delay(attempt, base, max_delay)


# Recognized token-counter field names inside a usage block. Matching is
# case-insensitive and covers the common host CLI spellings: Anthropic-style
# input/output tokens, OpenAI-style prompt/completion tokens, provider
# totals, and cache/reasoning counters.
TOKEN_FIELD_ALIASES: frozenset = frozenset({
    "input_tokens", "inputtokens",
    "prompt_tokens", "prompttokens",
    "output_tokens", "outputtokens",
    "completion_tokens", "completiontokens",
    "total_tokens", "totaltokens",
    "cache_creation_input_tokens", "cache_read_input_tokens",
    "cache_creation_tokens", "cache_read_tokens",
    "cached_tokens", "cache_write_tokens",
    "reasoning_tokens", "thinking_tokens",
})

# Field names that carry a host-declared grand total. When one is present it
# is the authoritative value: summing it together with its parts would
# double-count (input + output + total != total).
_TOTAL_FIELD_ALIASES: frozenset = frozenset({"total_tokens", "totaltokens"})

# Container key names under which hosts are known to REPORT a usage block
# (matched case-insensitively). A block reached through one of these keys is
# host-declared usage telemetry; a block that merely looks like usage is an
# inferred one and is mapped conservatively (see build_usage_envelope).
USAGE_CONTAINER_NAMES: frozenset = frozenset({
    "usage", "token_usage", "tokenusage", "tokens", "usage_report",
})

# Search bound: usage telemetry sits in the envelope around the result, not
# arbitrarily deep in it. The cap keeps pathological payloads bounded.
_USAGE_SEARCH_MAX_DEPTH = 8


def _as_number(value: Any) -> Optional[int]:
    """Return the value as an integer token count when it is a plain number.

    bools are excluded (True is not a count); integral floats are accepted
    because some hosts serialize counts as ``123.0``. Everything else is not
    a usable count and is never coerced into one (no invented numbers).
    Requirements: SWR-020(support) / DSR-033(不造假数)
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def _is_usage_shaped(obj: Any) -> bool:
    """True when the dict carries at least one numeric token-counter field. Requirements: SWR-020(support) / DSR-033(形状识别)"""
    if not isinstance(obj, dict):
        return False
    for key, value in obj.items():
        if str(key).lower() in TOKEN_FIELD_ALIASES and _as_number(value) is not None:
            return True
    return False


def _token_numerics(block: Dict[str, Any]) -> Tuple[int, Optional[int]]:
    """Return (sum_of_parts, declared_total) from a usage block.

    Only recognized token-counter fields contribute (an unrelated numeric
    such as ``num_turns`` must not inflate the token count); ``declared_total``
    is set when the host supplies a total field, in which case it wins over
    the summed parts.
    Requirements: SWR-020(support) / DSR-033(计数汇总)
    """
    parts: List[int] = []
    declared_total: Optional[int] = None
    for key, value in block.items():
        lowered = str(key).lower()
        if lowered not in TOKEN_FIELD_ALIASES:
            continue
        number = _as_number(value)
        if number is None:
            continue
        if lowered in _TOTAL_FIELD_ALIASES:
            # A grand total never also counts as a part; the first one wins.
            if declared_total is None:
                declared_total = number
        else:
            parts.append(number)
    return sum(parts), declared_total


def locate_usage_block(result: Any) -> Optional[Tuple[Dict[str, Any], str]]:
    """Locate the host usage block anywhere in a parsed JSON payload (O-02).

    Returns ``(block, origin)`` where ``origin`` is:

    - ``"named"``: the block was reached through a usage-like container key
      ("usage" / "token_usage" / "tokens", any case) — the HOST declares the
      object as its usage telemetry;
    - ``"shape"``: no usage-named container exists, but an object carries the
      recognizable token-counter fields — the block is inferred, and the
      caller must not promote it above "estimated".

    The conventional top-level ``usage`` key wins (back-compat), then
    usage-named containers in breadth-first (shallowest first) order, then
    usage-shaped objects in the same order. ``None`` when no part of the
    payload carries usage data: absence is reported as absence, never
    invented (SR-020 / design principle 8).
    Requirements: SWR-020(用量定位) / DSR-033(缺则None)
    """
    if not isinstance(result, dict):
        return None

    # Back-compat fast path: the conventional top-level block, taken as
    # host-declared regardless of its inner field names (an explicitly
    # emitted "usage" object without numbers is an explicit unavailable).
    top_level = result.get("usage")
    if isinstance(top_level, dict):
        return top_level, "named"

    named: Optional[Tuple[Dict[str, Any], str]] = None
    shaped: Optional[Tuple[Dict[str, Any], str]] = None
    frontier: List[Any] = [result]
    depth = 0
    while frontier and depth < _USAGE_SEARCH_MAX_DEPTH:
        next_frontier: List[Any] = []
        for node in frontier:
            if isinstance(node, dict):
                for key, value in node.items():
                    if not isinstance(value, dict):
                        continue
                    if str(key).lower() in USAGE_CONTAINER_NAMES and named is None:
                        named = (value, "named")
                    if shaped is None and _is_usage_shaped(value):
                        shaped = (value, "shape")
                    next_frontier.append(value)
            elif isinstance(node, list):
                next_frontier.extend(item for item in node if isinstance(item, (dict, list)))
        if named is not None:
            return named
        frontier = next_frontier
        depth += 1
    return shaped


def extract_usage(result: Any) -> Optional[Dict[str, Any]]:
    """Extract the usage block from a parsed structured worker result.

    Returns the usage dict when present (located anywhere in the payload,
    see locate_usage_block), otherwise None (LED domain treats this as
    USAGE_UNKNOWN and must not invent token counts).
    Requirements: SWR-020(support) / DSR-033(块提取)
    """
    found = locate_usage_block(result)
    return found[0] if found else None


def build_usage_envelope(
    parsed: Any,
    attempt_id: Optional[str],
    source: str,
) -> Optional[Dict[str, Any]]:
    """Map the located host usage block onto usage.schema semantics (DSR-033).

    Availability ladder (SWR-020 / O-02 — honest labeling, never invented):
    - a block the host DECLARED exact/estimated keeps that declaration;
    - a block the host declared unavailable stays unavailable with that
      reason, even when it carries numbers;
    - a host-NAMED usage block (usage/token_usage/... key) is the host's own
      telemetry and maps to "exact";
    - a block recognized only by its field shape maps conservatively to
      "estimated";
    - a block without any usable token number maps to "unavailable" with an
      explicit reason.

    The value is the host's declared total when it supplies one, otherwise
    the sum of the recognized token-counter fields. A payload without any
    usage block yields None; ``attempt_id`` is stamped from the claim this
    execution served (the service backfills its own authoritative claim
    attempt_id when unknown here).
    Requirements: SWR-020(可用性阶梯) / DSR-033(exact映射)
    """
    found = locate_usage_block(parsed)
    if found is None:
        return None
    block, origin = found

    usage: Dict[str, Any] = {
        "schema_version": "2.1",
        "dimension": "tokens",
        "unit": "tokens",
        "source": source,
    }
    if attempt_id:
        usage["attempt_id"] = attempt_id

    declared = block.get("availability")
    if declared == "unavailable":
        usage["availability"] = "unavailable"
        usage["value"] = None
        usage["reason"] = str(block.get("reason") or "host declared its usage block unavailable")
        return usage

    raw_in = block.get("input_tokens") if block.get("input_tokens") is not None else block.get("prompt_tokens")
    raw_out = block.get("output_tokens") if block.get("output_tokens") is not None else block.get("completion_tokens")
    in_tok = _as_number(raw_in)
    out_tok = _as_number(raw_out)
    parts_sum, declared_total = _token_numerics(block)
    if declared_total is None and not parts_sum:
        usage["availability"] = "unavailable"
        usage["value"] = None
        usage["reason"] = "host usage block contained no numeric token values"
        return usage

    if declared in ("exact", "estimated"):
        availability = declared
    else:
        availability = "exact" if origin == "named" else "estimated"
    usage["availability"] = availability
    usage["value"] = declared_total if declared_total is not None else parts_sum
    if in_tok is not None:
        usage["input_tokens"] = in_tok
    if out_tok is not None:
        usage["output_tokens"] = out_tok
    _enrich_verified_host_fields(usage, block, parsed)
    return usage


def _enrich_verified_host_fields(usage: Dict[str, Any], block: Dict[str, Any], parsed: Any) -> None:
    """Attach host-verified cost/context/subagent fields when the envelope carries them.

    Field names verified against the real Claude Code headless JSON envelope
    (CLI 2.1.337, 2026-12-10 live probe; `SDR21-012` closure): top-level
    ``total_cost_usd``, per-model ``modelUsage.{canonicalModel,contextWindow,
    maxOutputTokens,costUSD}``, usage-block cache counters and
    ``subagent_stats.{spawned,completed,failed}``. Every key is OPTIONAL and
    only emitted when the host supplied it -- absence stays absence (design
    principle 8); Codex envelopes carry no cost field and must not invent one.
    Keys are mirrored in `worker_result.schema.json` `$defs/usage`.
    """
    if not isinstance(parsed, dict):
        return

    cost = parsed.get("total_cost_usd")
    if isinstance(cost, (int, float)) and not isinstance(cost, bool) and cost >= 0:
        usage["cost_usd"] = round(float(cost), 6)

    cache_read = block.get("cache_read_input_tokens")
    if isinstance(cache_read, (int, float)) and not isinstance(cache_read, bool) and cache_read >= 0:
        usage["cache_read_input_tokens"] = int(cache_read)
    cache_creation = block.get("cache_creation_input_tokens")
    if isinstance(cache_creation, (int, float)) and not isinstance(cache_creation, bool) and cache_creation >= 0:
        usage["cache_creation_input_tokens"] = int(cache_creation)

    model_usage = parsed.get("modelUsage")
    if isinstance(model_usage, dict) and model_usage:
        _model, stats = next(iter(model_usage.items()))
        if isinstance(stats, dict):
            model_name = stats.get("canonicalModel") or _model
            if isinstance(model_name, str) and model_name:
                usage["model"] = model_name
            window = stats.get("contextWindow")
            if isinstance(window, (int, float)) and not isinstance(window, bool) and window > 0:
                usage["context_window_tokens"] = int(window)
            max_out = stats.get("maxOutputTokens")
            if isinstance(max_out, (int, float)) and not isinstance(max_out, bool) and max_out > 0:
                usage["max_output_tokens"] = int(max_out)

    subagents = parsed.get("subagent_stats")
    if isinstance(subagents, dict):
        for src_key, out_key in (("spawned", "subagent_spawned"), ("completed", "subagent_completed"), ("failed", "subagent_failed")):
            value = subagents.get(src_key)
            if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
                usage[out_key] = int(value)
