"""Headless Claude CLI driver adapter with x-* stripping, isolated cwd, and dual-stream fault classification (v2.1).

Aligned with SOFTWARE_DESIGN_V2_1.md §4.6 and SWR21-015:
- Strips all `x-*` annotation keys via `strip_x_keys` before passing `--json-schema`.
- Supports candidate CLI flags (`-p/--print`, `--output-format json|stream-json`, `--json-schema`,
  `--tools`, `--permission-mode`, `--setting-sources user`, `--add-dir`, `--resume`,
  `--max-budget-usd`, `--model`, `--effort`).
- Read-only by default: `--tools Read,Grep,Glob` and explicit `--permission-mode dontAsk`.
- Closes stdin dedicated pipe cleanly after writing prompt (never inherits runner stdin).
- Runs inside isolated empty `cwd` (never target root) to avoid loading target configs.
- Transport-only fence/prose stripping (zero semantic repair; bad JSON raises `category=format`).
- Raises `HostAuthError` on auth failures and `CircuitOpenError` on consecutive-failure trip.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from auditkit.contracts.errors import CircuitOpenError, HostAuthError, HostFailureError
from auditkit.contracts.schema_validator import strip_x_keys
from auditkit.hosts.errors import TerminationUncertainError
from auditkit.hosts.proc_utils import kill_process_group
from auditkit.hosts.retry import (
    CATEGORY_AUTH_ERROR,
    CATEGORY_FORMAT,
    CATEGORY_RATE_LIMIT,
    CATEGORY_TIMEOUT,
    backoff_delay_for_failure,
    build_usage_envelope,
    classify_exit_failure,
    extract_usage,
)




def _extract_transport_json(text: str) -> Dict[str, Any]:
    """Transport-only wrapper stripping (markdown fences & surrounding prose), never mutating JSON semantics."""
    clean = (text or "").strip()
    # Try direct JSON parse first so triple backticks inside valid JSON strings are never split/corrupted.
    try:
        parsed = json.loads(clean)
        if not isinstance(parsed, dict):
            raise json.JSONDecodeError("Expected JSON object", clean, 0)
        return parsed
    except json.JSONDecodeError:
        pass
    if clean.startswith("```json"):
        inner = clean[len("```json") :]
        fence_end = inner.rfind("```")
        if fence_end != -1:
            clean = inner[:fence_end].strip()
    elif clean.startswith("```"):
        inner = clean[len("```") :]
        nl = inner.find("\n")
        if nl != -1 and not inner[:nl].strip().startswith("{"):
            inner = inner[nl + 1 :]
        fence_end = inner.rfind("```")
        if fence_end != -1:
            clean = inner[:fence_end].strip()
    try:
        parsed = json.loads(clean)
        if not isinstance(parsed, dict):
            raise json.JSONDecodeError("Expected JSON object", clean, 0)
        return parsed
    except json.JSONDecodeError:
        start = clean.find("{")
        end = clean.rfind("}")
        if start != -1 and end > start:
            parsed = json.loads(clean[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        raise


READ_ONLY_TOOLS = "Read,Grep,Glob"
# Explicit headless permission mode (2026-11 counterexample #2): anything that
# would prompt is denied, so only the non-prompting read-only tools above run.
HEADLESS_PERMISSION_MODE = "dontAsk"


class ClaudeDriverAdapter:
    # Shared byte-stable implementation (hosts.proc_utils); staticmethod
    # keeps the self._kill_process_group(proc) call signature unchanged.
    _kill_process_group = staticmethod(kill_process_group)

    """Invokes Claude CLI cleanly as a headless read-only worker."""

    def __init__(
        self,
        claude_binary: str = "claude",
        timeout_seconds: int = 120,
        max_consecutive_failures: int = 3,
        max_retries: int = 2,
        backoff_base: float = 0.5,
        backoff_max: float = 30.0,
        rate_backoff_base: float = 30.0,
        rate_backoff_max: float = 120.0,
        *,
        output_format: str = "json",
        permission_mode: Optional[str] = HEADLESS_PERMISSION_MODE,
        setting_sources: Optional[str] = "user",
        tools: Optional[str] = READ_ONLY_TOOLS,
        add_dir: Optional[str] = None,
        model: Optional[str] = None,
        effort: Optional[str] = None,
        max_budget_usd: Optional[float] = None,
        json_schema: Optional[Dict[str, Any]] = None,
        resume_session_id: Optional[str] = None,
        task_cwd: Optional[str] = None,
    ) -> None:
        self._init_kwargs = dict(
            claude_binary=claude_binary, timeout_seconds=timeout_seconds,
            max_consecutive_failures=max_consecutive_failures, max_retries=max_retries,
            backoff_base=backoff_base, backoff_max=backoff_max,
            rate_backoff_base=rate_backoff_base, rate_backoff_max=rate_backoff_max,
            output_format=output_format, permission_mode=permission_mode,
            setting_sources=setting_sources, tools=tools, add_dir=add_dir,
            model=model, effort=effort, max_budget_usd=max_budget_usd,
            json_schema=json_schema, resume_session_id=resume_session_id,
            task_cwd=task_cwd,
        )
        self.claude_binary = claude_binary
        self.timeout_seconds = timeout_seconds
        self.max_consecutive_failures = max_consecutive_failures
        self.consecutive_failures = 0
        # Timeouts track a separate counter (`RUN-LESSONS sf-003`): a slow host
        # is not an outage -- conflating the two tripped the outage breaker on a
        # healthy host whose packets merely exceeded the 120s default clamp.
        self.max_consecutive_timeouts = max(4, max_consecutive_failures * 2)
        self.consecutive_timeouts = 0
        self._breaker_lock = threading.Lock()
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self.backoff_max = backoff_max
        self.rate_backoff_base = rate_backoff_base
        self.rate_backoff_max = rate_backoff_max
        self.output_format = output_format if output_format in ("json", "stream-json") else "json"
        self.permission_mode = permission_mode
        self.setting_sources = setting_sources
        self.tools = tools
        self.add_dir = add_dir
        self.model = model
        self.effort = effort
        self.max_budget_usd = max_budget_usd
        self.json_schema = strip_x_keys(json_schema) if json_schema is not None else None
        self.resume_session_id = resume_session_id
        self.task_cwd = task_cwd

    def build_command(self, *, json_schema: Optional[Dict[str, Any]] = None, resume_id: Optional[str] = None) -> List[str]:
        """Build Claude CLI invocation argv with x-* keys deterministically stripped from `--json-schema`."""
        cmd: List[str] = [self.claude_binary, "--print", "--output-format", self.output_format]
        if self.setting_sources:
            cmd.extend(["--setting-sources", str(self.setting_sources)])
        if self.permission_mode:
            cmd.extend(["--permission-mode", str(self.permission_mode)])
        if self.tools is not None:
            cmd.extend(["--tools", str(self.tools)])
        if self.add_dir:
            cmd.extend(["--add-dir", os.path.abspath(self.add_dir)])
        if self.model:
            cmd.extend(["--model", str(self.model)])
        if self.effort:
            cmd.extend(["--effort", str(self.effort)])
        if self.max_budget_usd is not None:
            cmd.extend(["--max-budget-usd", str(self.max_budget_usd)])
        res_id = resume_id or self.resume_session_id
        if res_id:
            cmd.extend(["--resume", str(res_id)])
        eff_schema = strip_x_keys(json_schema) if json_schema is not None else self.json_schema
        if eff_schema is not None:
            # CLI strict-mode parsers reject JSON-Schema meta keys ($schema/
            # $id/$comment) as unknown keywords/refs -- strip them from the
            # transport copy (2026-12-05 live run: `no schema with key or ref
            # "https://json-schema.org/draft/2020-12/schema"` x3 dispatches).
            if isinstance(eff_schema, dict):
                eff_schema = {k: v for k, v in eff_schema.items() if k not in ("$schema", "$id", "$comment")}
            cmd.extend(["--json-schema", json.dumps(eff_schema, separators=(",", ":"), ensure_ascii=False)])
        return cmd




    def fork_for_probe(self):
        """Fresh isolated clone for concurrency probing (SWR21-026 / sf-010).

        The probe must never mutate the production breaker's counters, so it
        runs against an identical throwaway instance built from the same
        read-only constructor parameters."""
        return type(self)(**dict(getattr(self, "_init_kwargs", {})))

    def execute_worker(
        self,
        prompt: str,
        timeout: Optional[int] = None,
        attempt_id: Optional[str] = None,
        *,
        json_schema: Optional[Dict[str, Any]] = None,
        resume_id: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
        """Run worker with circuit breaker, dual-stream error classification, and bounded retries."""
        breaker_lock = getattr(self, "_breaker_lock", None)
        if breaker_lock is None:
            breaker_lock = threading.Lock()
            self._breaker_lock = breaker_lock
        with breaker_lock:
            if self.consecutive_failures >= self.max_consecutive_failures:
                raise CircuitOpenError(
                    f"Circuit breaker tripped: {self.consecutive_failures} consecutive Claude host failures"
                )
            if self.consecutive_timeouts >= self.max_consecutive_timeouts:
                raise CircuitOpenError(
                    f"Circuit breaker tripped: {self.consecutive_timeouts} consecutive Claude task timeouts; "
                    "the host is alive but tasks exceed the time budget -- raise --task-timeout "
                    "(or set packet_max_chars/context_window_tokens so packets fit)"
                )

        attempt = 0
        # RUN-LESSONS M1 (2026-12-13, two-run evidence): the derived per-task
        # budget (e.g. 600s from an 88KB packet) killed the SAME oversized
        # tasks on two real targets; a manual 3x override eliminated every
        # timeout. The single timeout retry therefore runs at 3x the base
        # budget (capped at 3600s) instead of repeating a budget that already
        # proved too small -- the futile-retry concern (sf-003) is bounded by
        # the retry-at-most-once rule below.
        attempt_timeout = timeout or self.timeout_seconds
        while True:
            try:
                result = self._execute_once(
                    prompt,
                    attempt_id,
                    attempt_timeout,
                    json_schema=json_schema,
                    resume_id=resume_id,
                )
                # Breaker counters count LOGICAL tasks, not attempts
                # (SDR21-013 / 2026-12-12 review B2): a timeout retried once
                # and succeeded is zero; a timeout retried once and failed
                # again is ONE. Per-attempt counting made every retry
                # double-charge the breaker.
                with breaker_lock:
                    self.consecutive_failures = 0
                    self.consecutive_timeouts = 0
                return result
            except (TerminationUncertainError, HostAuthError, CircuitOpenError) as exc:
                if not isinstance(exc, CircuitOpenError):
                    with breaker_lock:
                        self.consecutive_failures += 1
                        tripped = self.consecutive_failures >= self.max_consecutive_failures
                        cf = self.consecutive_failures
                    if tripped and isinstance(exc, HostFailureError):
                        raise CircuitOpenError(
                            f"Circuit breaker tripped: {cf} consecutive Claude host failures"
                        )
                raise
            except HostFailureError as exc:
                terminal = (
                    (not exc.retryable)
                    or attempt >= self.max_retries
                    or (getattr(exc, "category", None) == CATEGORY_TIMEOUT and attempt >= 1)
                )
                if terminal:
                    if getattr(exc, "category", None) == CATEGORY_TIMEOUT:
                        with breaker_lock:
                            self.consecutive_timeouts += 1
                            ct = self.consecutive_timeouts
                        if ct >= self.max_consecutive_timeouts:
                            raise CircuitOpenError(
                                f"Circuit breaker tripped: {ct} consecutive Claude task timeouts; "
                                "the host is alive but tasks exceed the time budget -- raise --task-timeout "
                                "(or set packet_max_chars/context_window_tokens so packets fit)"
                            )
                    else:
                        with breaker_lock:
                            self.consecutive_failures += 1
                            cf = self.consecutive_failures
                        if cf >= self.max_consecutive_failures:
                            raise CircuitOpenError(
                                f"Circuit breaker tripped: {cf} consecutive Claude host failures"
                            )
                    raise
                # A timeout is retried at most once: the same oversized packet
                # against the same clamp rarely succeeds on repeat, and each
                # futile retry burns the full time budget again (sf-003).
                attempt += 1
                if getattr(exc, "category", None) == CATEGORY_TIMEOUT:
                    attempt_timeout = min(3600, max(attempt_timeout, 1) * 3)
                delay = backoff_delay_for_failure(
                    attempt,
                    getattr(exc, "category", None),
                    self.backoff_base,
                    self.backoff_max,
                    self.rate_backoff_base,
                    self.rate_backoff_max,
                )
                if delay > 0:
                    time.sleep(delay)

    def _execute_once(
        self,
        prompt: str,
        attempt_id: Optional[str],
        effective_timeout: int,
        *,
        json_schema: Optional[Dict[str, Any]] = None,
        resume_id: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
        cmd = self.build_command(json_schema=json_schema, resume_id=resume_id)
        created_tmp_cwd = False
        run_cwd = self.task_cwd
        if not run_cwd:
            run_cwd = tempfile.mkdtemp(prefix="auditkit-claude-cwd-")
            created_tmp_cwd = True

        proc = None
        stdout = ""
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=os.path.abspath(run_cwd),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                preexec_fn=os.setsid if hasattr(os, "setsid") else None,
            )

            stdout, stderr = proc.communicate(input=prompt, timeout=effective_timeout)
            ret_code = proc.returncode

            if ret_code != 0:
                category, retryable = classify_exit_failure(stderr, ret_code, stdout=stdout)
                if category == CATEGORY_AUTH_ERROR:
                    raise HostAuthError(
                        f"Claude authentication failure: stderr={stderr[:200]!r} stdout_tail={stdout[-200:]!r}"
                    )
                if category == CATEGORY_RATE_LIMIT:
                    exc = HostFailureError(
                        f"Claude rate limited: stderr={stderr[:200]!r} stdout_tail={stdout[-200:]!r}",
                        retryable=True,
                    )
                else:
                    exc = HostFailureError(
                        f"Claude process exited with code {ret_code}: "
                        f"stderr={stderr[:200]!r} stdout_tail={stdout[-200:]!r}",
                        retryable=retryable,
                    )
                exc.category = category
                raise exc

            envelope_usage_block = None
            work_text = stdout.strip()
            is_wrapped_envelope = False
            try:
                envelope = json.loads(work_text)
            except json.JSONDecodeError:
                envelope = None
            if isinstance(envelope, dict) and isinstance(envelope.get("result"), str):
                is_wrapped_envelope = True
                work_text = envelope["result"].strip()
                if isinstance(envelope.get("usage"), dict):
                    envelope_usage_block = envelope["usage"]

            try:
                parsed = _extract_transport_json(work_text)
            except json.JSONDecodeError as e:
                exc = HostFailureError(
                    f"Failed to parse worker JSON output: {e}\nRaw output: {stdout[:200]}",
                    retryable=True,
                )
                exc.category = CATEGORY_FORMAT
                raise exc

            usage = None
            if envelope_usage_block is not None:
                # Pass the FULL envelope, not just its usage block: the usage
                # locator consumes the named "usage" container, while the
                # verified-host-field enrichment (SDR21-012) reads the
                # envelope's TOP-LEVEL total_cost_usd / modelUsage /
                # subagent_stats. Wrapping only the usage block here silently
                # dropped every verified field in driver mode.
                usage = build_usage_envelope(envelope, attempt_id, source=type(self).__name__)
            elif not is_wrapped_envelope:
                # Bare JSON stdout (not wrapped in a CLI `{"result": "<str>"}`
                # envelope): allow top-level host telemetry extraction while
                # keeping wrapped inner worker payloads unable to spoof usage.
                usage = build_usage_envelope(parsed, attempt_id, source=type(self).__name__)
            return parsed, usage

        except subprocess.TimeoutExpired:
            # Kill before any breaker raise: the breaker path must not leak the
            # timed-out worker process group (DA-05 / IFC-04, sf-009 audit F7).
            confirmed = self._kill_process_group(proc) if proc else False
            if not confirmed:
                raise TerminationUncertainError(
                    f"Claude execution timed out after {effective_timeout}s and "
                    "process-group termination could not be confirmed"
                )
            if self.consecutive_timeouts >= self.max_consecutive_timeouts:
                raise CircuitOpenError(
                    f"Circuit breaker tripped: {self.consecutive_timeouts} consecutive Claude task timeouts; "
                    "the host is alive but tasks exceed the time budget -- raise --task-timeout "
                    "(or set packet_max_chars/context_window_tokens so packets fit)"
                )
            timeout_exc = HostFailureError(f"Claude execution timed out after {effective_timeout}s", retryable=True)
            timeout_exc.category = CATEGORY_TIMEOUT
            raise timeout_exc

        except Exception:
            if proc and proc.poll() is None:
                self._kill_process_group(proc)
            raise

        finally:
            if created_tmp_cwd:
                shutil.rmtree(run_cwd, ignore_errors=True)

    def extract_usage(self, result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        return extract_usage(result)


