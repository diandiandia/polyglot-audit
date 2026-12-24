"""Optional OS-sandboxed S4 dynamic proof runner (`ProveRunner`, SWR21-021 / SD §4.7).

Implements SWR21-021 / SDR21-031:
- S4 is disabled by default (`run --enable-s4` only) and only runs against High/Critical
  `confirmed` (`E2`) findings using `bucket_3_escalate`.
- Strictly verifies 4 OS sandbox preconditions BEFORE any target code runs:
  1. `no_network`: network isolated (`no_network is True`, no allow_network flag).
  2. `readonly_target`: target root mounted/treated read-only (`readonly_target is True`,
     `target_writable` not True, `tmpdir` disjoint from target tree).
  3. `tmpdir_only`: non-empty writable `tmpdir` isolated outside target tree (`tmpdir_only is True`).
  4. `resource_caps`: positive `timeout_seconds >= 1` and `max_memory_mb >= 16` + OS caps available.
- The `command` path (the runner itself launches target code) additionally MEASURES
  the four conditions at OS level before the target runs: a probe child is launched
  through the same optional `wrapper` prefix (e.g. `bwrap --unshare-net ...`), env,
  cwd and rlimits, and reports its network interfaces (only `lo` allowed), whether the
  target root is writable (`os.access`, non-mutating), whether `tmpdir` is writable and
  the effective `RLIMIT_CPU`/`RLIMIT_AS`. Any contradiction with the declared config
  refuses execution. The injected `executor` path is attested by the embedder.
- Failure of ANY precondition raises `SandboxUnavailableError` immediately without
  launching target code, preserving finding at `evidence_level == 'E2'`.
- Sole `E3` producer: writes `prove/<prove_id>.json` atomically (`fsync` + `os.replace`)
  and attaches validated `ProveRecord` + monotonic `E2 -> E3` transition.
"""

from __future__ import annotations

import copy
import datetime
import hashlib
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

try:
    import resource as _resource
except ImportError:  # pragma: no cover - non-POSIX
    _resource = None  # type: ignore[assignment]

from auditkit.contracts.errors import InvalidInputError, PathEscapeError, SandboxUnavailableError

SANDBOX_CHECKS = ("no_network", "readonly_target", "tmpdir_only", "resource_caps")

# Runs inside the same wrapper/env/cwd/rlimits as the target command (argv: target, tmpdir).
_OS_PROBE_SCRIPT = r"""
import json, os, socket, sys
try:
    import resource
    cpu = resource.getrlimit(resource.RLIMIT_CPU)[0]
    mem = resource.getrlimit(resource.RLIMIT_AS)[0]
except Exception:
    cpu = mem = None
try:
    ifaces = sorted(n for _, n in socket.if_nameindex())
except OSError:
    try:
        ifaces = sorted(os.listdir("/sys/class/net"))
    except OSError:
        ifaces = None
target, tmpdir = sys.argv[1], sys.argv[2]
print(json.dumps({
    "interfaces": ifaces,
    "target_writable": os.path.exists(target) and os.access(target, os.W_OK),
    "tmpdir_writable": os.path.isdir(tmpdir) and os.access(tmpdir, os.W_OK),
    "rlimit_cpu": cpu,
    "rlimit_as": mem,
}))
"""


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _is_subpath(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _atomic_write_json(dest_path: Path, payload: Dict[str, Any]) -> bytes:
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    raw_bytes = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    tmp_path = dest_path.parent / f".{dest_path.name}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        with open(tmp_path, "wb") as f:
            f.write(raw_bytes)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, dest_path)
        dir_fd = os.open(dest_path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return raw_bytes


class ProveRunner:
    """Sole authorized producer of `E3` proof artifacts via 4-check OS sandbox."""

    @staticmethod
    def verify_sandbox_preconditions(
        sandbox_cfg: Any,
        *,
        target_dir: Optional[str | Path] = None,
    ) -> Dict[str, bool]:
        """Programmatically verify all 4 OS sandbox preconditions before execution.

        Raises `SandboxUnavailableError` if any precondition fails.
        """
        if not isinstance(sandbox_cfg, dict):
            raise SandboxUnavailableError(
                "sandbox_cfg must be an object specifying OS sandbox guarantees",
                details={"missing_checks": list(SANDBOX_CHECKS)},
            )

        missing: List[str] = []
        checks: Dict[str, bool] = {}

        # 1. no_network
        net_ok = (
            sandbox_cfg.get("no_network") is True
            and sandbox_cfg.get("allow_network") is not True
            and sandbox_cfg.get("network_isolated", True) is True
        )
        checks["no_network"] = net_ok
        if not net_ok:
            missing.append("no_network")

        # 2. readonly_target + 3. tmpdir_only
        raw_tmpdir = sandbox_cfg.get("tmpdir")
        tmpdir_ok = (
            isinstance(raw_tmpdir, str)
            and bool(raw_tmpdir.strip())
            and "\0" not in raw_tmpdir
            and sandbox_cfg.get("tmpdir_only", True) is True
        )
        ro_ok = (
            sandbox_cfg.get("readonly_target") is True
            and sandbox_cfg.get("target_writable") is not True
        )

        if tmpdir_ok:
            tmpdir_path = Path(raw_tmpdir)
            try:
                tmpdir_path.mkdir(parents=True, exist_ok=True)
                if not os.access(tmpdir_path, os.W_OK):
                    tmpdir_ok = False
            except OSError:
                tmpdir_ok = False
            if target_dir is not None and ro_ok:
                target_path = Path(target_dir)
                if (
                    _is_subpath(tmpdir_path, target_path)
                    or _is_subpath(target_path, tmpdir_path)
                    or tmpdir_path.resolve() == target_path.resolve()
                ):
                    ro_ok = False
                    tmpdir_ok = False

        checks["readonly_target"] = ro_ok
        checks["tmpdir_only"] = tmpdir_ok
        if not ro_ok:
            missing.append("readonly_target")
        if not tmpdir_ok:
            missing.append("tmpdir_only")

        # 4. resource_caps
        timeout_val = sandbox_cfg.get("timeout_seconds")
        mem_val = sandbox_cfg.get("max_memory_mb")
        caps_ok = (
            isinstance(timeout_val, int)
            and not isinstance(timeout_val, bool)
            and timeout_val >= 1
            and isinstance(mem_val, int)
            and not isinstance(mem_val, bool)
            and mem_val >= 16
            and sandbox_cfg.get("resource_caps", True) is True
            and sandbox_cfg.get("os_sandbox_available", True) is True
            and sandbox_cfg.get("sandbox_backend") != "none"
            and os.name == "posix"
        )
        checks["resource_caps"] = caps_ok
        if not caps_ok:
            missing.append("resource_caps")

        if missing:
            raise SandboxUnavailableError(
                f"OS sandbox preconditions unsatisfied ({', '.join(missing)}); S4 execution refused and finding stays E2",
                details={"missing_checks": missing, "checks": checks},
            )

        return checks

    @staticmethod
    def measure_os_sandbox(
        wrapper: List[str],
        *,
        target_dir: Optional[str | Path],
        tmpdir: Path,
        env: Dict[str, str],
        preexec: Optional[Callable[[], None]],
        timeout_s: int,
        cpu_limit: int,
        mem_limit_bytes: int,
    ) -> Dict[str, Any]:
        """Measure the four sandbox conditions from inside the execution context (SDR21-031).

        Raises `SandboxUnavailableError` when the probe cannot run or any measured
        condition contradicts the declared configuration; returns the measurements.
        """
        target = str(Path(target_dir).resolve()) if target_dir is not None else ""
        try:
            proc = subprocess.run(
                [*wrapper, sys.executable, "-c", _OS_PROBE_SCRIPT, target, str(tmpdir)],
                cwd=str(tmpdir),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                preexec_fn=preexec,
            )
            measured = json.loads((proc.stdout or "").strip().splitlines()[-1])
            if proc.returncode != 0 or not isinstance(measured, dict):
                raise ValueError(f"probe exit {proc.returncode}")
        except (OSError, ValueError, IndexError, subprocess.SubprocessError) as exc:
            raise SandboxUnavailableError(
                f"OS sandbox self-probe could not run ({type(exc).__name__}: {exc}); S4 execution refused and finding stays E2",
                details={"missing_checks": ["os_probe"]},
            ) from exc

        ifaces = measured.get("interfaces")
        cpu = measured.get("rlimit_cpu")
        mem = measured.get("rlimit_as")
        checks = {
            "no_network": isinstance(ifaces, list) and set(ifaces) <= {"lo"},
            "readonly_target": bool(target) and measured.get("target_writable") is False,
            "tmpdir_only": measured.get("tmpdir_writable") is True,
            "resource_caps": (
                isinstance(cpu, int) and 0 < cpu <= cpu_limit
                and isinstance(mem, int) and 0 < mem <= mem_limit_bytes
            ),
        }
        failed = [k for k in SANDBOX_CHECKS if not checks[k]]
        if failed:
            raise SandboxUnavailableError(
                f"OS sandbox self-probe contradicts declared config ({', '.join(failed)}); S4 execution refused and finding stays E2",
                details={"missing_checks": failed, "checks": checks, "measured": measured},
            )
        return measured

    def execute(
        self,
        finding: Dict[str, Any],
        sandbox_cfg: Dict[str, Any],
        *,
        run_dir: Optional[str | Path] = None,
        attempt_id: str = "",
        prove_task_id: str = "",
        target_dir: Optional[str | Path] = None,
        command: Optional[List[str]] = None,
        executor: Optional[Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Execute bounded S4 dynamic verification inside verified OS sandbox preconditions.

        Returns `{"prove_record": ..., "finding": ..., "reproduced": bool}`.
        Never mutates `finding` if `SandboxUnavailableError` is raised (`E2` remains intact).
        """
        if not isinstance(finding, dict) or not finding.get("finding_id"):
            raise InvalidInputError("finding must carry non-empty finding_id")
        if finding.get("verdict") != "confirmed" or finding.get("evidence_level") not in ("E2", "E3"):
            raise InvalidInputError(
                "S4 dynamic proof requires a 'confirmed' finding at evidence_level 'E2'"
            )

        # Verify all 4 OS sandbox preconditions strictly BEFORE invoking target execution.
        checks = self.verify_sandbox_preconditions(sandbox_cfg, target_dir=target_dir)

        tmpdir_path = Path(str(sandbox_cfg["tmpdir"])).resolve()
        timeout_s = int(sandbox_cfg["timeout_seconds"])
        max_mem_mb = int(sandbox_cfg["max_memory_mb"])
        max_cpu_s = int(sandbox_cfg.get("max_cpu_seconds") or timeout_s)

        os_probe: Dict[str, Any] = {"mode": "executor_attested"}
        if executor is not None:
            raw_exec = executor(copy.deepcopy(finding), dict(sandbox_cfg)) or {}
            exit_code = int(raw_exec.get("exit_code", 0 if raw_exec.get("reproduced") else 1))
            reproduced = bool(raw_exec.get("reproduced", exit_code == 0))
            cmd_used = list(raw_exec.get("command") or command or ["sandbox-executor"])
            stdout_text = str(raw_exec.get("stdout") or "")
            stderr_text = str(raw_exec.get("stderr") or "")
        elif command is not None and len(command) > 0:
            raw_wrapper = sandbox_cfg.get("wrapper") or []
            if not isinstance(raw_wrapper, list) or not all(isinstance(w, str) and w for w in raw_wrapper):
                raise SandboxUnavailableError(
                    "sandbox_cfg.wrapper must be a list of non-empty strings",
                    details={"missing_checks": ["os_probe"]},
                )
            wrapper = list(raw_wrapper)
            cmd_used = [*wrapper, *(str(c) for c in command)]
            clean_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "TMPDIR": str(tmpdir_path),
                "TEMP": str(tmpdir_path),
                "TMP": str(tmpdir_path),
                "HOME": str(tmpdir_path),
            }

            def _apply_rlimits() -> None:
                if _resource is not None:
                    cpu_lim = max(1, max_cpu_s)
                    _resource.setrlimit(_resource.RLIMIT_CPU, (cpu_lim, cpu_lim))
                    mem_bytes = max(16, max_mem_mb) * 1024 * 1024
                    _resource.setrlimit(_resource.RLIMIT_AS, (mem_bytes, mem_bytes))

            cpu_lim = max(1, max_cpu_s)
            mem_bytes_lim = max(16, max_mem_mb) * 1024 * 1024
            measured = self.measure_os_sandbox(
                wrapper,
                target_dir=target_dir,
                tmpdir=tmpdir_path,
                env=clean_env,
                preexec=_apply_rlimits if _resource is not None else None,
                timeout_s=timeout_s,
                cpu_limit=cpu_lim,
                mem_limit_bytes=mem_bytes_lim,
            )
            os_probe = {"mode": "measured", "wrapper": wrapper, "measured": measured}

            proc = subprocess.run(
                cmd_used,
                cwd=str(tmpdir_path),
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                preexec_fn=_apply_rlimits if _resource is not None else None,
            )
            exit_code = int(proc.returncode)
            reproduced = exit_code == 0
            stdout_text = proc.stdout or ""
            stderr_text = proc.stderr or ""
        else:
            raise SandboxUnavailableError(
                "S4 execution requires an explicit sandboxed command or executor",
                details={"missing_checks": ["executor_missing"]},
            )

        finding_id = str(finding["finding_id"])
        eff_attempt = attempt_id or f"att-prove-{uuid.uuid4().hex[:8]}"
        eff_prove_task = prove_task_id or f"pt-{uuid.uuid4().hex[:8]}"
        prove_id = f"prv-{uuid.uuid4().hex[:8]}"
        rel_artifact = f"prove/{prove_id}.json"

        artifact_body: Dict[str, Any] = {
            "schema_version": "2.1",
            "prove_id": prove_id,
            "prove_task_id": eff_prove_task,
            "finding_id": finding_id,
            "attempt_id": eff_attempt,
            "reproduced": reproduced,
            "exit_code": exit_code,
            "command": cmd_used,
            "sandbox_checks": checks,
            "os_probe": os_probe,
            "stdout_excerpt": stdout_text[:4096],
            "stderr_excerpt": stderr_text[:4096],
            "reproduced_at": _utc_now_iso(),
        }

        if run_dir is not None:
            run_path = Path(run_dir).resolve()
            art_dest = (run_path / rel_artifact).resolve()
            try:
                art_dest.relative_to(run_path)
            except ValueError as exc:
                raise PathEscapeError(f"Prove artifact path escapes run_dir: {rel_artifact}") from exc
            written_bytes = _atomic_write_json(art_dest, artifact_body)
            output_sha = hashlib.sha256(written_bytes).hexdigest()
        else:
            raw = (json.dumps(artifact_body, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
            output_sha = hashlib.sha256(raw).hexdigest()

        prove_record: Dict[str, Any] = {
            "prove_id": prove_id,
            "finding_id": finding_id,
            "attempt_id": eff_attempt,
            "sandbox_verified": True,
            "sandbox_checks": dict(checks),
            "os_probe": os_probe,
            "command": cmd_used,
            "exit_code": exit_code,
            "artifact_path": rel_artifact,
            "output_sha256": output_sha,
            "reproduced_at": artifact_body["reproduced_at"],
        }

        updated_finding = copy.deepcopy(finding)
        prov = updated_finding.setdefault("provenance", {})
        prove_tasks = list(prov.get("prove_tasks") or [])
        if eff_prove_task not in prove_tasks:
            prove_tasks.append(eff_prove_task)
        prov["prove_tasks"] = prove_tasks
        prov["prove_record_ref"] = rel_artifact
        updated_finding["prove_record"] = prove_record

        if reproduced and updated_finding.get("evidence_level") == "E2":
            updated_finding["evidence_level"] = "E3"
            updated_finding.setdefault("evidence_history", []).append(
                {
                    "from_level": "E2",
                    "to_level": "E3",
                    "attempt_id": eff_attempt,
                    "reason": f"Dynamic exploit reproduced in verified OS sandbox ({rel_artifact})",
                    "ts": prove_record["reproduced_at"],
                }
            )

        return {
            "prove_record": prove_record,
            "finding": updated_finding,
            "reproduced": reproduced,
            "artifact_path": rel_artifact,
        }
