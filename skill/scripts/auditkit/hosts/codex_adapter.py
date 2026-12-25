"""Headless Codex CLI driver adapter with x-* stripping, isolated `-C` cwd, and timeout/brace parity (v2.1).

Aligned with SOFTWARE_DESIGN_V2_1.md §4.6 and SWR21-015:
- Strips all `x-*` annotation keys via `strip_x_keys` before writing `--output-schema`.
- Supports candidate CLI flags (`codex exec`, `--skip-git-repo-check`, `--json`, `-o`,
  `--output-schema`, `--sandbox read-only`, `-C <abs_cwd>`, `-m`, `-c`, `codex exec resume`).
- Always runs inside isolated empty `-C <abs_cwd>` (never mutable target repo).
- Fixes v1 asymmetries: includes timeout category assignment, outermost brace `{...}`
  extraction, token fallback parsing, `HostAuthError`, and `CircuitOpenError`.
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




def _extract_codex_stdout_envelope(text: str) -> Optional[Dict[str, Any]]:
    """Extract the full JSONL envelope dict carrying a `usage` object from Codex stdout."""
    clean = (text or "").strip()
    if not clean:
        return None
    envelope: Optional[Dict[str, Any]] = None
    for line in clean.splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            ev = json.loads(s)
        except json.JSONDecodeError:
            continue
        if isinstance(ev, dict) and isinstance(ev.get("usage"), dict):
            envelope = ev
    if envelope is not None:
        return envelope
    try:
        parsed, block = _extract_codex_json(clean)
        if block is not None and isinstance(parsed, dict):
            merged = dict(parsed)
            merged.setdefault("usage", block)
            return merged
        if isinstance(parsed, dict) and isinstance(parsed.get("usage"), dict):
            return parsed
    except Exception:
        pass
    return None


def _extract_codex_json(text: str) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """Strip markdown fences / JSONL envelopes / outer prose cleanly without mutating semantics."""
    clean = (text or "").strip()
    envelope_usage: Optional[Dict[str, Any]] = None

    # Support JSONL stream events from `codex exec --json`
    if "\n" in clean and clean.lstrip().startswith("{"):
        last_message_text: Optional[str] = None
        for line in clean.splitlines():
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                ev = json.loads(s)
            except json.JSONDecodeError:
                continue
            if isinstance(ev, dict):
                if isinstance(ev.get("usage"), dict):
                    envelope_usage = ev["usage"]
                msg = ev.get("msg") or ev.get("item") or {}
                if isinstance(msg, dict) and isinstance(msg.get("text"), str):
                    last_message_text = msg["text"]
                elif isinstance(ev.get("result"), str):
                    last_message_text = ev["result"]
        if last_message_text is not None:
            clean = last_message_text.strip()

    # Try direct JSON parse first so triple backticks inside valid JSON strings are never split/corrupted.
    try:
        parsed_direct = json.loads(clean)
        if isinstance(parsed_direct, dict):
            return parsed_direct, envelope_usage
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
        return parsed, envelope_usage
    except json.JSONDecodeError:
        start = clean.find("{")
        end = clean.rfind("}")
        if start != -1 and end > start:
            parsed = json.loads(clean[start : end + 1])
            if isinstance(parsed, dict):
                return parsed, envelope_usage
        raise


class CodexDriverAdapter:
    # Shared byte-stable implementation (hosts.proc_utils); staticmethod
    # keeps the self._kill_process_group(proc) call signature unchanged.
    _kill_process_group = staticmethod(kill_process_group)

    """Invokes Codex CLI cleanly as a headless read-only worker."""

    def __init__(
        self,
        codex_binary: str = "codex",
        timeout_seconds: int = 120,
        max_consecutive_failures: int = 3,
        max_retries: int = 2,
        backoff_base: float = 0.5,
        backoff_max: float = 30.0,
        rate_backoff_base: float = 30.0,
        rate_backoff_max: float = 120.0,
        *,
        sandbox_mode: str = "read-only",
        use_json_events: bool = True,
        model: Optional[str] = None,
        config_overrides: Optional[List[str]] = None,
        output_schema: Optional[Dict[str, Any]] = None,
        resume_session_id: Optional[str] = None,
        task_cwd: Optional[str] = None,
    ) -> None:
        self._init_kwargs = dict(
            codex_binary=codex_binary, timeout_seconds=timeout_seconds,
            max_consecutive_failures=max_consecutive_failures, max_retries=max_retries,
            backoff_base=backoff_base, backoff_max=backoff_max,
            rate_backoff_base=rate_backoff_base, rate_backoff_max=rate_backoff_max,
            sandbox_mode=sandbox_mode, use_json_events=use_json_events,
            model=model, config_overrides=list(config_overrides or []),
            output_schema=output_schema, resume_session_id=resume_session_id,
            task_cwd=task_cwd,
        )
        self.codex_binary = codex_binary
        self.timeout_seconds = timeout_seconds
        self.max_consecutive_failures = max_consecutive_failures
        self.consecutive_failures = 0
        # Separate timeout counter (`RUN-LESSONS sf-003`): a slow host is not an
        # outage -- same rationale as the Claude adapter.
        self.max_consecutive_timeouts = max(4, max_consecutive_failures * 2)
        self.consecutive_timeouts = 0
        self._breaker_lock = threading.Lock()
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self.backoff_max = backoff_max
        self.rate_backoff_base = rate_backoff_base
        self.rate_backoff_max = rate_backoff_max
        self.sandbox_mode = sandbox_mode
        self.use_json_events = use_json_events
        self.model = model
        self.config_overrides = list(config_overrides or [])
        self.output_schema = strip_x_keys(output_schema) if output_schema is not None else None
        self.resume_session_id = resume_session_id
        self.task_cwd = task_cwd

    def build_command(
        self,
        *,
        cwd_abs: str,
        output_file: Optional[str] = None,
        schema_file: Optional[str] = None,
        resume_id: Optional[str] = None,
    ) -> List[str]:
        """Build Codex CLI argv (`codex exec` or `codex exec resume`) with isolated `-C <abs_cwd>`."""
        cmd: List[str] = [self.codex_binary, "exec"]
        res_id = resume_id or self.resume_session_id
        if res_id:
            cmd.extend(["resume", str(res_id)])
        cmd.append("--skip-git-repo-check")
        if self.sandbox_mode:
            cmd.extend(["--sandbox", self.sandbox_mode])
        cmd.extend(["-C", os.path.abspath(cwd_abs)])
        if self.use_json_events:
            cmd.append("--json")
        if output_file:
            cmd.extend(["-o", os.path.abspath(output_file)])
        if schema_file:
            cmd.extend(["--output-schema", os.path.abspath(schema_file)])
        if self.model:
            cmd.extend(["-m", str(self.model)])
        for kv in self.config_overrides:
            cmd.extend(["-c", str(kv)])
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
        output_schema: Optional[Dict[str, Any]] = None,
        resume_id: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
        breaker_lock = getattr(self, "_breaker_lock", None)
        if breaker_lock is None:
            breaker_lock = threading.Lock()
            self._breaker_lock = breaker_lock
        with breaker_lock:
            if self.consecutive_failures >= self.max_consecutive_failures:
                raise CircuitOpenError(
                    f"Circuit breaker tripped: {self.consecutive_failures} consecutive Codex host failures"
                )
            if self.consecutive_timeouts >= self.max_consecutive_timeouts:
                raise CircuitOpenError(
                    f"Circuit breaker tripped: {self.consecutive_timeouts} consecutive Codex task timeouts; "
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
                    output_schema=output_schema,
                    resume_id=resume_id,
                )
                # Breaker counters count LOGICAL tasks, not attempts
                # (SDR-013 / 2026-12-12 review B2; parity with Claude):
                # a timeout retried once and succeeded is zero; retried once
                # and failed again is ONE.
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
                            f"Circuit breaker tripped: {cf} consecutive Codex host failures"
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
                                f"Circuit breaker tripped: {ct} consecutive Codex task timeouts; "
                                "the host is alive but tasks exceed the time budget -- raise --task-timeout "
                                "(or set packet_max_chars/context_window_tokens so packets fit)"
                            )
                    else:
                        with breaker_lock:
                            self.consecutive_failures += 1
                            cf = self.consecutive_failures
                        if cf >= self.max_consecutive_failures:
                            raise CircuitOpenError(
                                f"Circuit breaker tripped: {cf} consecutive Codex host failures"
                            )
                    raise
                # Timeouts are retried at most once (sf-003, parity with Claude).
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
        output_schema: Optional[Dict[str, Any]] = None,
        resume_id: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
        workdir = tempfile.mkdtemp(prefix="auditkit-codex-cwd-")
        run_cwd = os.path.abspath(self.task_cwd or workdir)
        schema_file: Optional[str] = None
        output_file: Optional[str] = None

        eff_schema = strip_x_keys(output_schema) if output_schema is not None else self.output_schema
        if isinstance(eff_schema, dict):
            eff_schema = {k: v for k, v in eff_schema.items() if k not in ("$schema", "$id", "$comment")}
        if eff_schema is not None:
            schema_file = os.path.join(workdir, "output_schema.json")
            with open(schema_file, "w", encoding="utf-8") as sf:
                json.dump(eff_schema, sf)
            output_file = os.path.join(workdir, "last_message.json")

        cmd = self.build_command(
            cwd_abs=run_cwd,
            output_file=output_file,
            schema_file=schema_file,
            resume_id=resume_id,
        )

        proc = None
        stdout = ""
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=run_cwd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                preexec_fn=os.setsid if hasattr(os, "setsid") else None,
            )

            stdout, stderr = proc.communicate(input=prompt + "\n", timeout=effective_timeout)
            if proc.returncode != 0:
                category, retryable = classify_exit_failure(stderr, proc.returncode, stdout=stdout)
                if category == CATEGORY_AUTH_ERROR:
                    raise HostAuthError(
                        f"Codex authentication failure: stderr={stderr[:200]!r} stdout_tail={stdout[-200:]!r}"
                    )
                if category == CATEGORY_RATE_LIMIT:
                    exc = HostFailureError(
                        f"Codex rate limited: stderr={stderr[:200]!r} stdout_tail={stdout[-200:]!r}",
                        retryable=True,
                    )
                else:
                    exc = HostFailureError(
                        f"Codex process exited with code {proc.returncode}: "
                        f"stderr={stderr[:200]!r} stdout_tail={stdout[-200:]!r}",
                        retryable=retryable,
                    )
                exc.category = category
                raise exc

            stdout_envelope = _extract_codex_stdout_envelope(stdout)
            raw_output = stdout
            used_output_file = False
            if output_file and os.path.isfile(output_file):
                try:
                    with open(output_file, "r", encoding="utf-8") as fh:
                        msg_txt = fh.read().strip()
                    if msg_txt:
                        raw_output = msg_txt
                        used_output_file = True
                except OSError:
                    pass

            parsed, env_usage_block = _extract_codex_json(raw_output)
            usage = None
            # Never trust the worker-writable `-o` file (`last_message.json`) for
            # usage telemetry: only accept usage from the host CLI stdout stream.
            if not used_output_file and env_usage_block is not None:
                raw_envelope = _extract_codex_stdout_envelope(stdout)
                if raw_envelope is not None:
                    eff_envelope = dict(raw_envelope)
                    eff_envelope["usage"] = env_usage_block
                    usage = build_usage_envelope(eff_envelope, attempt_id, source=type(self).__name__)
            if usage is None and stdout_envelope is not None:
                usage = build_usage_envelope(stdout_envelope, attempt_id, source=type(self).__name__)
            return parsed, usage

        except subprocess.TimeoutExpired:
            # Kill before any breaker raise: no worker process-group leak on the
            # breaker path (DA-05 / IFC-04, sf-009 audit F7; parity with Claude).
            confirmed = self._kill_process_group(proc) if proc else False
            if not confirmed:
                raise TerminationUncertainError(
                    f"Codex worker timed out after {effective_timeout}s and "
                    "process-group termination could not be confirmed"
                )
            if self.consecutive_timeouts >= self.max_consecutive_timeouts:
                raise CircuitOpenError(
                    f"Circuit breaker tripped: {self.consecutive_timeouts} consecutive Codex task timeouts; "
                    "the host is alive but tasks exceed the time budget -- raise --task-timeout "
                    "(or set packet_max_chars/context_window_tokens so packets fit)"
                )
            timeout_exc = HostFailureError(
                f"Codex worker timed out after {effective_timeout}s", retryable=True
            )
            timeout_exc.category = CATEGORY_TIMEOUT
            raise timeout_exc

        except json.JSONDecodeError as e:
            exc = HostFailureError(
                f"Failed to parse Codex JSON output: {e}\nRaw output: {stdout[:200]}",
                retryable=True,
            )
            exc.category = CATEGORY_FORMAT
            raise exc

        except Exception:
            if proc and proc.poll() is None:
                self._kill_process_group(proc)
            raise

        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def extract_usage(self, result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        return extract_usage(result)


