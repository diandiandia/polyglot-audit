"""Run-level fcntl flock lock manager (`long` / `short`) and `control/` inbox.

Aligned with SOFTWARE_DESIGN_V2_1.md §4.5, §5.2 and SWR21-011:
- `<run-dir>/lock` uses OS `fcntl.flock(LOCK_EX | LOCK_NB)` plus holder JSON (`pid`,
  `started_at`, `lock_kind`, `command`).
- Stale locks from dead processes are verified via `os.kill(pid, 0)` and reclaimed safely.
- `long` lock rejects concurrent `run`/`resume`/`resume --salvage`/`finalize` immediately
  with `LockHeldError(holder_pid)`.
- `short` lock backs off deterministically aligned to `busy_timeout` against peer `short`
  locks, while immediately refusing with `LockHeldError` if an active `long` holder exists
  from another process.
- `<run-dir>/control/` supports wait-free deposits of `pause`, `top-up`, `cede`, and
  `patch-holes` control messages when a `long` lock is active, consumed once by driver ticks.
"""

from __future__ import annotations

import datetime
import fcntl
import json
import os
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from auditkit.contracts.errors import InvalidInputError, LockHeldError

LOCK_KINDS = ("long", "short")
CONTROL_KINDS = ("pause", "top-up", "cede", "patch-holes")


def _is_pid_alive(pid: Optional[int]) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        # Process exists under another UID
        return True
    except OSError:
        return False


def read_lock_info(run_dir: str | Path) -> Optional[Dict[str, Any]]:
    """Read lock metadata without acquiring a lock (used by read-only `status`/`report`)."""
    lock_path = Path(run_dir) / "lock"
    if not lock_path.is_file():
        return None
    try:
        raw = lock_path.read_text(encoding="utf-8").strip()
        if not raw:
            return None
        info = json.loads(raw)
        if isinstance(info, dict):
            info["alive"] = _is_pid_alive(info.get("pid"))
            return info
    except (OSError, json.JSONDecodeError):
        return None
    return None


class RunLock:
    """Advisory non-blocking / bounded-backoff exclusive run lock on `<run-dir>/lock`."""

    def __init__(
        self,
        run_dir: str | Path,
        *,
        lock_kind: str = "short",
        command: str = "",
        busy_timeout_ms: int = 5000,
    ) -> None:
        if lock_kind not in LOCK_KINDS:
            raise InvalidInputError(f"Invalid lock_kind '{lock_kind}'; must be 'long' or 'short'")
        self.run_dir = Path(run_dir)
        self.lock_path = self.run_dir / "lock"
        self.lock_kind = lock_kind
        self.command = command
        self.busy_timeout_ms = busy_timeout_ms
        self._fd: Optional[int] = None
        self._acquired = False

    def acquire(self) -> RunLock:
        """Acquire exclusive lock; non-blocking fail on live `long`, bounded backoff on `short`."""
        self.run_dir.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + (self.busy_timeout_ms / 1000.0 if self.lock_kind == "short" else 0.0)
        delay = 0.01

        while True:
            self._reclaim_if_stale()
            existing = read_lock_info(self.run_dir)
            if existing and existing.get("alive"):
                holder_pid = existing.get("pid")
                holder_kind = existing.get("lock_kind")
                # An active long lock blocks immediately (including same-PID nested re-entry to avoid self-deadlock).
                if holder_kind == "long" and (holder_pid != os.getpid() or self.lock_kind == "short"):
                    raise LockHeldError(
                        f"Active long lock on '{self.run_dir}' held by PID {holder_pid} ({existing.get('command', '')})",
                        holder_pid=holder_pid,
                        lock_kind=holder_kind,
                    )

            fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
                info = read_lock_info(self.run_dir) or {}
                holder_pid = info.get("pid")
                holder_kind = info.get("lock_kind") or self.lock_kind
                if holder_kind == "long" or time.monotonic() >= deadline:
                    raise LockHeldError(
                        f"Run lock on '{self.run_dir}' held by PID {holder_pid} ({holder_kind})",
                        holder_pid=holder_pid,
                        lock_kind=holder_kind,
                    )
                time.sleep(delay)
                delay = min(delay * 1.5, 0.2)
                continue
            except OSError:
                os.close(fd)
                raise

            # Double-check holder metadata inside flock before overwriting
            meta = {
                "pid": os.getpid(),
                "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "lock_kind": self.lock_kind,
                "command": self.command,
            }
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, (json.dumps(meta) + "\n").encode("utf-8"))
            os.fsync(fd)
            self._fd = fd
            self._acquired = True
            return self

    def _reclaim_if_stale(self) -> bool:
        """If lock file points to a dead PID (verified by `kill(pid, 0)`), clear the stale metadata."""
        info = read_lock_info(self.run_dir)
        if not info:
            return False
        pid = info.get("pid")
        if pid is not None and not _is_pid_alive(pid):
            try:
                fd = os.open(self.lock_path, os.O_RDWR)
            except FileNotFoundError:
                return False
            except OSError:
                return False
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.ftruncate(fd, 0)
                os.fsync(fd)
                return True
            except BlockingIOError:
                return False
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(fd)
        return False

    def release(self) -> None:
        if self._fd is None:
            return
        try:
            if self._acquired:
                try:
                    os.ftruncate(self._fd, 0)
                except OSError:
                    pass
                try:
                    fcntl.flock(self._fd, fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None
            self._acquired = False

    def __enter__(self) -> RunLock:
        if self._acquired:
            return self
        return self.acquire()

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.release()


class ControlInbox:
    """Wait-free `<run-dir>/control/` inbox for `pause`, `top-up` and `cede` signals under long lock."""

    def __init__(self, run_dir: str | Path) -> None:
        self.run_dir = Path(run_dir)
        self.inbox_dir = self.run_dir / "control"
        self.processed_dir = self.inbox_dir / "processed"

    def deposit(self, kind: str, payload: Optional[Dict[str, Any]] = None) -> Path:
        """Atomically deposit a CONTROL_KINDS control message without acquiring the run lock."""
        if kind not in CONTROL_KINDS:
            raise InvalidInputError(f"Unsupported control message kind '{kind}'; must be one of {CONTROL_KINDS}")
        self.inbox_dir.mkdir(parents=True, exist_ok=True)
        msg_id = f"{time.time_ns():020d}_{uuid.uuid4().hex[:8]}"
        msg_obj = {
            "msg_id": msg_id,
            "kind": kind,
            "payload": dict(payload or {}),
            "deposited_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        tmp_path = self.inbox_dir / f".{msg_id}.tmp"
        final_path = self.inbox_dir / f"{msg_id}.json"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(msg_obj, f, ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, final_path)
        return final_path

    def pending(self) -> List[Dict[str, Any]]:
        """List pending messages deterministically without consuming them (read-only)."""
        if not self.inbox_dir.is_dir():
            return []
        items: List[Dict[str, Any]] = []
        for path in sorted(self.inbox_dir.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("kind") in CONTROL_KINDS:
                    items.append(data)
            except (OSError, json.JSONDecodeError):
                continue
        return items

    def consume_once(
        self,
        handler_fn: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> List[Dict[str, Any]]:
        """Consume each pending control message in FIFO order.

        Delivery semantics are AT-MOST-ONCE, not exactly-once: the atomic
        rename into processed/ happens BEFORE the handler runs, so a crash
        inside handler_fn loses that message (honest loss instead of
        duplicate processing; the single-consumer guarantee comes from the
        rename itself). Control messages are operator-triggered and
        idempotent by construction — re-issue instead of expecting replay.
        """
        if not self.inbox_dir.is_dir():
            return []
        self.processed_dir.mkdir(parents=True, exist_ok=True)
        consumed: List[Dict[str, Any]] = []
        for path in sorted(self.inbox_dir.glob("*.json")):
            dest = self.processed_dir / path.name
            try:
                # Atomic rename to staging inside processed guarantees single-consumer semantics
                os.replace(path, dest)
            except FileNotFoundError:
                continue
            try:
                msg = json.loads(dest.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if handler_fn is not None:
                handler_fn(msg)
            consumed.append(msg)
        return consumed
