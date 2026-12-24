"""Streaming deterministic snapshot collector, drift detector, and shared snapshot mounter.

Aligned with SOFTWARE_DESIGN_V2_1.md §4.3 and SWR21-006, SWR21-007:
- Hygiene exclusions (VCS, build dirs, binary extensions) ALWAYS take priority over `include`.
- Default symlink-safe: does not follow symlinks; opens via `O_NOFOLLOW` + realpath re-verify.
- Streaming SHA-256 digest & 1-based closed interval line count (empty=0, CRLF=1, trailing NL adds none).
- Disk full (`ENOSPC`) and pre/post content tampering raise `SnapshotDriftError`.
- `Collector.mount_shared(prior_run, ...)` reuses prior snapshots safely via reflink, unprivileged
  read-only hardlink (`euid != 0` + clear write bits verification), or directory copy.
"""

from __future__ import annotations

import codecs
import errno
import fcntl
import hashlib
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from auditkit.contracts.errors import LedgerCorruptError, PathEscapeError, SnapshotDriftError
from auditkit.snapshot.manifest import SnapshotManifest, compute_root_hash
from auditkit.snapshot.paths import (
    check_symlink_safety,
    ensure_local_posix_fs,
    validate_canonical_relpath,
)

GAP_DECODE_FAILURE = "decode_failure"
GAP_DRIFT_DETECTED = "drift_detected"
GAP_READ_FAILURE = "read_failure"
GAP_SYMLINK_EXCLUDED = "symlink_excluded"
GAP_CONTROL_CHAR_PATH = "control_char_path"

def has_control_char(relpath: str) -> bool:
    """True when a path carries C0/DEL control characters (e.g. `\n`) that would corrupt line-oriented records."""
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in relpath)

LANGUAGE_SNIFF_BYTES = 4096
STREAM_CHUNK_BYTES = 65536
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_FICLONE = 0x40049409  # Linux ioctl for COW reflink

HYGIENE_DIR_RULES: Dict[str, Tuple[str, str]] = {
    ".git": ("hygiene_vcs", "Inside excluded directory: .git"),
    ".hg": ("hygiene_vcs", "Inside excluded directory: .hg"),
    ".svn": ("hygiene_vcs", "Inside excluded directory: .svn"),
    "node_modules": ("hygiene_build", "Inside excluded directory: node_modules"),
    "__pycache__": ("hygiene_build", "Inside excluded directory: __pycache__"),
    ".pytest_cache": ("hygiene_build", "Inside excluded directory: .pytest_cache"),
    ".venv": ("hygiene_build", "Inside excluded directory: .venv"),
    "venv": ("hygiene_build", "Inside excluded directory: venv"),
    "dist": ("hygiene_build", "Inside excluded directory: dist"),
    "build": ("hygiene_build", "Inside excluded directory: build"),
    "target": ("hygiene_build", "Inside excluded directory: target"),
    ".mypy_cache": ("hygiene_build", "Inside excluded directory: .mypy_cache"),
}

ARCHIVE_EXTENSIONS = frozenset({".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar"})

BINARY_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".pdf",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".o",
        ".a",
        ".class",
        ".jar",
        ".war",
        ".pyc",
        ".pyo",
        ".wasm",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
    }
)

def check_hygiene_exclusion(relpath: str) -> Tuple[bool, str, str]:
    """Return `(excluded, rule, reason)` for non-overridable VCS/build/binary hygiene rules."""
    parts = [p for p in relpath.replace("\\", "/").split("/") if p]
    for seg in parts[:-1]:
        if seg in HYGIENE_DIR_RULES:
            rule, reason = HYGIENE_DIR_RULES[seg]
            return True, rule, reason
    if parts and parts[0] in HYGIENE_DIR_RULES:
        rule, reason = HYGIENE_DIR_RULES[parts[0]]
        return True, rule, reason
    ext = os.path.splitext(relpath)[1].lower()
    if ext in ARCHIVE_EXTENSIONS:
        return True, "hygiene_archive", f"Excluded archive extension ({ext})"
    if ext in BINARY_EXTENSIONS:
        return True, "hygiene_binary", f"Excluded binary/media extension ({ext})"
    return False, "", ""

def _safe_git_env() -> Dict[str, str]:
    """Return a minimal isolated environment for read-only git metadata probes."""
    env: Dict[str, str] = {}
    for key in ("PATH", "LANG", "LC_ALL"):
        if key in os.environ:
            env[key] = os.environ[key]
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_ATTR_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


_SAFE_GIT_CONFIG_ARGS = (
    "-c", "core.fsmonitor=false",
    "-c", "core.hooksPath=" + os.devnull,
    "-c", "core.pager=cat",
    "-c", "protocol.file.allow=never",
    "-c", "core.sshCommand=false",
    "-c", "diff.external=false",
)


def check_git_status(target_dir: str | Path) -> Dict[str, Any]:
    """Detect Git repository clean/dirty/non_git/unknown metadata read-only."""
    git_env = _safe_git_env()
    try:
        proc = subprocess.run(
            ["git", "--no-optional-locks", *_SAFE_GIT_CONFIG_ARGS, "-C", str(target_dir), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=15,
            stdin=subprocess.DEVNULL,
            env=git_env,
        )
    except FileNotFoundError:
        return {"status": "unknown", "reason": "git binary not available"}
    except subprocess.TimeoutExpired:
        return {"status": "unknown", "reason": "git status probe timed out"}
    except OSError as exc:
        return {"status": "unknown", "reason": f"git probe failed: {exc}"}

    if proc.returncode != 0:
        return {
            "status": "non_git",
            "reason": (proc.stderr or "not a git repository").strip()[:200],
        }
    dirty = bool(proc.stdout.strip())
    head = "unknown"
    try:
        head_proc = subprocess.run(
            ["git", "--no-optional-locks", *_SAFE_GIT_CONFIG_ARGS, "-C", str(target_dir), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            stdin=subprocess.DEVNULL,
            env=git_env,
        )
        if head_proc.returncode == 0 and head_proc.stdout.strip():
            head = head_proc.stdout.strip()[:40]
    except (OSError, subprocess.TimeoutExpired):
        pass
    out: Dict[str, Any] = {"vcs": "git", "head": head, "dirty": dirty}
    if dirty:
        out["status"] = "dirty"
        out["details"] = proc.stdout.strip()[:500]
    else:
        out["status"] = "clean"
    return out

class SnapshotCollector:
    """Collects and freezes immutable content-addressed snapshots."""

    def __init__(
        self,
        target_dir: str | Path,
        snapshot_dest_dir: str | Path,
        is_excluded_fn: Optional[Callable[[str], Tuple[bool, str]]] = None,
        language_detector_fn: Optional[Callable[[str, bytes], Tuple[str, str]]] = None,
        reject_dirty_git: bool = False,
        on_drift: str = "raise",
        knowledge_dir: Optional[str | Path] = None,
        enforce_hygiene_first: bool = True,
    ) -> None:
        if on_drift not in ("raise", "record"):
            raise LedgerCorruptError(f"Unsupported on_drift policy: {on_drift!r}")
        self.target_dir = Path(os.path.realpath(os.path.abspath(target_dir)))
        self.snapshot_dest_dir = Path(os.path.realpath(os.path.abspath(snapshot_dest_dir)))
        self.is_excluded_fn = is_excluded_fn or (lambda p: (False, ""))
        self.language_detector_fn = language_detector_fn or (lambda p, b: ("unknown", "default"))
        self.reject_dirty_git = reject_dirty_git
        self.on_drift = on_drift
        self.knowledge_dir = (
            Path(os.path.realpath(os.path.abspath(knowledge_dir))) if knowledge_dir else None
        )
        self.enforce_hygiene_first = enforce_hygiene_first

    def collect(self) -> SnapshotManifest:
        """Execute streaming snapshot freeze with pre/post metadata and SHA-256 verification."""
        if not self.target_dir.exists() or not self.target_dir.is_dir():
            raise SnapshotDriftError(f"Target directory does not exist: {self.target_dir}")

        ensure_local_posix_fs(self.snapshot_dest_dir.parent)
        temp_dest = self.snapshot_dest_dir.parent / f"{self.snapshot_dest_dir.name}.tmp"
        if temp_dest.exists():
            shutil.rmtree(temp_dest)
        temp_dest.mkdir(parents=True, exist_ok=True)

        try:
            git_status = check_git_status(self.target_dir)
            if git_status.get("status") == "dirty" and self.reject_dirty_git:
                raise SnapshotDriftError(
                    "Source Git worktree is dirty; refusing to freeze snapshot",
                    details={"source_control": git_status},
                )

            pre_inventory = self._scan_source_tree()
            collected_files: List[Dict[str, Any]] = []
            excluded_files: List[Dict[str, Any]] = []
            gaps: List[Dict[str, Any]] = []
            collected_hashes: Dict[str, str] = {}

            for relpath in sorted(pre_inventory.keys()):
                src_path = self.target_dir / relpath
                dest_path = temp_dest / relpath

                if src_path.is_symlink():
                    escaped = not check_symlink_safety(self.target_dir, src_path)
                    detail = (
                        "symlink target escapes target root"
                        if escaped
                        else "symlinks are not traversed by default"
                    )
                    excluded_files.append(
                        {"path": relpath, "rule": "hygiene_symlink", "reason": f"symlink_excluded: {detail}"}
                    )
                    gaps.append(
                        {
                            "kind": GAP_SYMLINK_EXCLUDED,
                            "reason": GAP_SYMLINK_EXCLUDED,
                            "path": relpath,
                            "message": detail,
                            "detail": detail,
                        }
                    )
                    continue

                if not src_path.is_file():
                    continue

                # SDR21-021 hardening: control characters in a path are excluded
                # (not hashed) so manifests, ledgers and reports stay line-safe.
                if has_control_char(relpath):
                    shown = relpath.encode("unicode_escape").decode("ascii")
                    excluded_files.append(
                        {"path": shown, "rule": "hygiene_control_char_path", "reason": GAP_CONTROL_CHAR_PATH}
                    )
                    gaps.append(
                        {
                            "kind": GAP_CONTROL_CHAR_PATH,
                            "reason": GAP_CONTROL_CHAR_PATH,
                            "path": shown,
                            "message": "path contains control characters; excluded from snapshot",
                            "detail": "path contains control characters; excluded from snapshot",
                        }
                    )
                    continue

                # Hygiene exclusion priority ALWAYS beats include rules
                if self.enforce_hygiene_first:
                    hyg_excl, hyg_rule, hyg_reason = check_hygiene_exclusion(relpath)
                    if hyg_excl:
                        excluded_files.append(
                            {"path": relpath, "rule": hyg_rule, "reason": hyg_reason}
                        )
                        continue

                # Scope/rule exclusion check
                is_excl, excl_reason = self._evaluate_exclusion(relpath)
                if is_excl:
                    rule_tag = excl_reason[0] if isinstance(excl_reason, tuple) else "scope_exclusion"
                    reason_text = excl_reason[1] if isinstance(excl_reason, tuple) else (excl_reason or "Excluded by rule")
                    excluded_files.append(
                        {"path": relpath, "rule": str(rule_tag), "reason": str(reason_text)}
                    )
                    continue

                try:
                    stream_meta = self._stream_copy_and_hash(src_path, dest_path)
                except SnapshotDriftError:
                    raise
                except OSError as exc:
                    if exc.errno == errno.ENOSPC:
                        raise SnapshotDriftError(
                            f"Out of disk space (ENOSPC) copying '{relpath}'",
                            details={"path": relpath, "errno": exc.errno},
                        ) from exc
                    gaps.append(
                        {
                            "kind": GAP_READ_FAILURE,
                            "reason": GAP_READ_FAILURE,
                            "path": relpath,
                            "message": str(exc),
                            "detail": str(exc),
                        }
                    )
                    continue

                if not self._resolved_within_target(src_path):
                    dest_path.unlink(missing_ok=True)
                    gaps.append(
                        {
                            "kind": GAP_READ_FAILURE,
                            "reason": GAP_READ_FAILURE,
                            "path": relpath,
                            "message": "resolved path escaped target root after open",
                            "detail": "resolved path escaped target root after open",
                        }
                    )
                    continue

                encoding = stream_meta["encoding"]
                is_binary = encoding == "binary"
                if is_binary:
                    gaps.append(
                        {
                            "kind": GAP_DECODE_FAILURE,
                            "reason": GAP_DECODE_FAILURE,
                            "path": relpath,
                            "message": "binary content detected (inventoried only; skipped by analyzer)",
                            "detail": "binary content detected (inventoried only; skipped by analyzer)",
                        }
                    )

                collected_hashes[relpath] = stream_meta["sha256"]
                language, component = self.language_detector_fn(relpath, stream_meta["head_bytes"])
                collected_files.append(
                    {
                        "path": relpath,
                        "sha256": stream_meta["sha256"],
                        "bytes": stream_meta["bytes"],
                        "line_count": stream_meta["line_count"],
                        "encoding": encoding,
                        "component": component,
                        "language": language,
                        "is_binary": is_binary,
                    }
                )

            post_inventory = self._scan_source_tree()
            self._verify_drift(pre_inventory, post_inventory)
            content_drift = self._verify_content_hashes(collected_hashes)
            drift_detected = bool(content_drift)
            if drift_detected and self.on_drift == "raise":
                raise SnapshotDriftError(
                    f"Source file contents changed during snapshot collection: {len(content_drift)} files",
                    details={"modified": content_drift[:10]},
                )
            for drifted_path in content_drift:
                gaps.append(
                    {
                        "kind": GAP_DRIFT_DETECTED,
                        "reason": GAP_DRIFT_DETECTED,
                        "path": drifted_path,
                        "message": "content digest changed during collection window",
                        "detail": "content digest changed during collection window",
                    }
                )

            root_hash = compute_root_hash(collected_files)
            snapshot_id = f"snp-{root_hash[:12]}"
            assumptions = self._knowledge_assumptions(collected_files)
            non_binary_files = [f for f in collected_files if not f.get("is_binary")]
            denominators = {
                "snapshot_total": len(collected_files),
                "plan_scoped_total": len(non_binary_files),
                "snapshot_lines": sum(int(f["line_count"]) for f in collected_files),
                "plan_scoped_lines": sum(int(f["line_count"]) for f in non_binary_files),
            }
            manifest = SnapshotManifest(
                snapshot_id=snapshot_id,
                files=collected_files,
                excluded=excluded_files,
                collection_assumptions=assumptions,
                gaps=gaps,
                source_control=git_status,
                drift_detected=drift_detected,
                root_hash=root_hash,
                denominators=denominators,
                mount_info={"mode": "fresh", "readonly_verified": False},
            )
            manifest.save_json(str(temp_dest / "manifest.json"))

            if self.snapshot_dest_dir.exists():
                raise SnapshotDriftError(f"Snapshot destination already exists: {self.snapshot_dest_dir}")
            temp_dest.rename(self.snapshot_dest_dir)
            return manifest

        except Exception:
            if temp_dest.exists():
                shutil.rmtree(temp_dest, ignore_errors=True)
            raise

    def _evaluate_exclusion(self, relpath: str) -> Tuple[bool, Any]:
        res = self.is_excluded_fn(relpath)
        if isinstance(res, tuple) and len(res) >= 2:
            return bool(res[0]), res[1] if len(res) == 2 else (res[1], res[2])
        return False, ""

    def _stream_copy_and_hash(self, src_path: Path, dest_path: Path) -> Dict[str, Any]:
        """Stream file bytes via O_NOFOLLOW, computing sha256, line count, and writing to snapshot."""
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(src_path, os.O_RDONLY | _NOFOLLOW)
        hasher = hashlib.sha256()
        total_bytes = 0
        head_chunks: List[bytes] = []
        head_len = 0
        # Incremental line and UTF-8 / binary classification
        utf8_dec = codecs.getincrementaldecoder("utf-8")(errors="strict")
        utf8_failed = False
        has_nul = False
        line_count = 0

        def _feed_text(text: str, state: List[Any]) -> None:
            for ch in text:
                if state[1]:
                    if ch == "\n":
                        state[1] = False
                        state[3] = True
                        continue
                    state[1] = False
                if ch == "\r":
                    state[0] += 1
                    state[1] = True
                    state[2] = True
                    state[3] = True
                elif ch == "\n":
                    state[0] += 1
                    state[2] = True
                    state[3] = True
                else:
                    state[2] = True
                    state[3] = False

        utf8_state: List[Any] = [0, False, False, False]
        latin_state: List[Any] = [0, False, False, False]

        try:
            with open(dest_path, "wb") as out_f:
                while True:
                    chunk = os.read(fd, STREAM_CHUNK_BYTES)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    hasher.update(chunk)
                    if head_len < LANGUAGE_SNIFF_BYTES:
                        need = LANGUAGE_SNIFF_BYTES - head_len
                        head_chunks.append(chunk[:need])
                        head_len += len(head_chunks[-1])
                    if b"\x00" in chunk:
                        has_nul = True
                    if not utf8_failed:
                        try:
                            txt = utf8_dec.decode(chunk, final=False)
                            _feed_text(txt, utf8_state)
                        except UnicodeDecodeError:
                            utf8_failed = True
                    _feed_text(chunk.decode("latin1"), latin_state)
                    try:
                        out_f.write(chunk)
                    except OSError as write_exc:
                        if write_exc.errno == errno.ENOSPC:
                            raise SnapshotDriftError(
                                f"Out of disk space (ENOSPC) writing '{dest_path}'",
                                details={"path": str(dest_path), "errno": errno.ENOSPC},
                            ) from write_exc
                        raise
            if not utf8_failed:
                try:
                    _feed_text(utf8_dec.decode(b"", final=True), utf8_state)
                except UnicodeDecodeError:
                    utf8_failed = True
        finally:
            os.close(fd)

        if total_bytes == 0:
            line_count, encoding = 0, "utf-8"
        elif utf8_failed and has_nul:
            line_count, encoding = 0, "binary"
        elif utf8_failed:
            encoding = "latin1"
            line_count = latin_state[0] + (1 if (latin_state[2] and not latin_state[3]) else 0)
        else:
            encoding = "utf-8"
            line_count = utf8_state[0] + (1 if (utf8_state[2] and not utf8_state[3]) else 0)

        return {
            "sha256": hasher.hexdigest(),
            "bytes": total_bytes,
            "line_count": line_count,
            "encoding": encoding,
            "head_bytes": b"".join(head_chunks),
        }

    def _knowledge_assumptions(self, collected_files: List[Dict[str, Any]]) -> List[str]:
        assumptions = [
            "Source tree remained stable during collection window",
            "Symlinks not traversed outside target root",
        ]
        if self.knowledge_dir is None:
            return assumptions
        languages = sorted({f.get("language", "unknown") for f in collected_files if not f.get("is_binary")})
        uncovered = [
            lang
            for lang in languages
            if lang != "unknown" and not (self.knowledge_dir / "languages" / lang / "signals.json").exists()
        ]
        if uncovered:
            assumptions.append("No knowledge signal definitions for collected languages: " + ", ".join(uncovered))
        return assumptions

    def _read_file_nofollow(self, path: Path) -> bytes:
        """Read file bytes without following symlinks (test/probe-isolation hook)."""
        fd = os.open(path, os.O_RDONLY | _NOFOLLOW)
        try:
            chunks: List[bytes] = []
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)

    def _resolved_within_target(self, path: Path) -> bool:
        resolved = Path(os.path.realpath(path))
        try:
            resolved.relative_to(self.target_dir)
            return True
        except ValueError:
            return False

    def _scan_source_tree(self) -> Dict[str, Tuple[int, float]]:
        entries: Dict[str, Tuple[int, float]] = {}
        for root, dirs, files in os.walk(self.target_dir):
            # Prune non-overridable VCS directories during traversal when safe, but keep entries for excluded log
            for fname in files:
                full_path = Path(root) / fname
                try:
                    rel_path = full_path.relative_to(self.target_dir).as_posix()
                    canonical = validate_canonical_relpath(rel_path)
                    st = full_path.lstat()
                    entries[canonical] = (st.st_size, st.st_mtime)
                except (OSError, PathEscapeError):
                    continue
        return entries

    def _verify_drift(
        self,
        pre_scan: Dict[str, Tuple[int, float]],
        post_scan: Dict[str, Tuple[int, float]],
    ) -> None:
        pre_keys = set(pre_scan.keys())
        post_keys = set(post_scan.keys())
        added = post_keys - pre_keys
        removed = pre_keys - post_keys
        if added or removed:
            raise SnapshotDriftError(
                f"Source tree modified during snapshot collection: added {len(added)}, removed {len(removed)} files",
                details={"added": list(added)[:10], "removed": list(removed)[:10]},
            )
        modified = [p for p in pre_keys if pre_scan[p] != post_scan[p]]
        if modified:
            raise SnapshotDriftError(
                f"Source files modified during snapshot collection: {len(modified)} files altered",
                details={"modified": modified[:10]},
            )

    def _verify_content_hashes(self, collected_hashes: Dict[str, str]) -> List[str]:
        drift: List[str] = []
        for relpath in sorted(collected_hashes.keys()):
            src = self.target_dir / relpath
            try:
                if not self._resolved_within_target(src):
                    drift.append(relpath)
                    continue
                fd = os.open(src, os.O_RDONLY | _NOFOLLOW)
                hasher = hashlib.sha256()
                try:
                    while True:
                        chunk = os.read(fd, STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        hasher.update(chunk)
                finally:
                    os.close(fd)
                actual = hasher.hexdigest()
            except OSError:
                drift.append(relpath)
                continue
            if actual != collected_hashes[relpath]:
                drift.append(relpath)
        return drift

class Collector:
    """High-level V2.1 Snapshot Collector supporting fresh freeze and shared snapshot mounting."""

    def freeze(
        self,
        target: Path | str,
        snapshot_dest_dir: Path | str,
        *,
        is_excluded_fn: Optional[Callable[[str], Tuple[bool, str]]] = None,
        language_detector_fn: Optional[Callable[[str, bytes], Tuple[str, str]]] = None,
        knowledge_dir: Optional[Path | str] = None,
    ) -> SnapshotManifest:
        collector = SnapshotCollector(
            target_dir=target,
            snapshot_dest_dir=snapshot_dest_dir,
            is_excluded_fn=is_excluded_fn,
            language_detector_fn=language_detector_fn,
            knowledge_dir=knowledge_dir,
        )
        return collector.collect()

    def mount_shared(
        self,
        prior_run: Path | str,
        target_run_dir: Path | str,
        mode: str = "auto",
        *,
        euid_override: Optional[int] = None,
        reflink_fn: Optional[Callable[[Path, Path], bool]] = None,
    ) -> SnapshotManifest:
        """Reuse an already-frozen prior run's snapshot cleanly under strict read-only guarantees."""
        if mode not in ("auto", "reflink", "hardlink", "copy"):
            raise SnapshotDriftError(f"Unsupported shared mount mode '{mode}'")

        prior_root = Path(os.path.realpath(os.path.abspath(str(prior_run))))
        target_root = Path(os.path.realpath(os.path.abspath(str(target_run_dir))))
        ensure_local_posix_fs(target_root)

        prior_snap_dir = prior_root / "snapshot"
        prior_manifest_path = prior_snap_dir / "manifest.json"
        if not prior_manifest_path.is_file():
            raise SnapshotDriftError(f"Prior run has no frozen snapshot manifest at '{prior_manifest_path}'")

        prior_manifest = SnapshotManifest.load_json(str(prior_manifest_path))
        # Mandatory pre-reuse integrity check
        prior_manifest.verify(prior_snap_dir)

        dest_snap_dir = target_root / "snapshot"
        if dest_snap_dir.exists():
            raise SnapshotDriftError(f"Destination snapshot already exists at '{dest_snap_dir}'")

        euid = os.geteuid() if euid_override is None else int(euid_override)
        temp_snap = target_root / "snapshot.tmp"
        if temp_snap.exists():
            shutil.rmtree(temp_snap)
        temp_snap.mkdir(parents=True, exist_ok=True)

        chosen_mode = mode
        readonly_verified = False
        try:
            if mode in ("auto", "reflink"):
                if self._try_reflink_tree(prior_manifest, prior_snap_dir, temp_snap, reflink_fn=reflink_fn):
                    chosen_mode = "reflink"
                    readonly_verified = self._lock_and_verify_readonly(prior_manifest, temp_snap)
                elif mode == "reflink":
                    raise SnapshotDriftError("COW/reflink unsupported on target filesystem")
                else:
                    shutil.rmtree(temp_snap)
                    temp_snap.mkdir(parents=True, exist_ok=True)

            if chosen_mode in ("auto", "hardlink"):
                if euid == 0:
                    if mode == "hardlink":
                        raise PathEscapeError(
                            "Hardlink snapshot reuse refused under privileged UID (euid == 0)"
                        )
                    chosen_mode = "copy"
                else:
                    # SDR21-006: clear and verify write bits on the shared source
                    # inodes BEFORE linking; a failed check never yields a hardlink.
                    source_readonly = self._lock_and_verify_readonly(prior_manifest, prior_snap_dir)
                    if source_readonly and self._hardlink_tree(prior_manifest, prior_snap_dir, temp_snap):
                        chosen_mode = "hardlink"
                        readonly_verified = self._lock_and_verify_readonly(prior_manifest, temp_snap)
                    elif mode == "hardlink":
                        raise SnapshotDriftError("Hardlink staging failed or could not verify read-only mode")
                    else:
                        shutil.rmtree(temp_snap)
                        temp_snap.mkdir(parents=True, exist_ok=True)
                        chosen_mode = "copy"

            if chosen_mode == "copy":
                self._copy_tree(prior_manifest, prior_snap_dir, temp_snap)
                readonly_verified = self._lock_and_verify_readonly(prior_manifest, temp_snap)

            prior_manifest.verify(temp_snap)
            updated = prior_manifest.with_mount_info(
                {
                    "mode": chosen_mode,
                    "source_run_dir": str(prior_root),
                    "euid": euid,
                    "readonly_verified": readonly_verified,
                }
            )
            updated.save_json(str(temp_snap / "manifest.json"))
            temp_snap.rename(dest_snap_dir)
            return updated
        except Exception:
            if temp_snap.exists():
                shutil.rmtree(temp_snap, ignore_errors=True)
            raise

    @staticmethod
    def _try_reflink_tree(
        manifest: SnapshotManifest,
        src_root: Path,
        dst_root: Path,
        *,
        reflink_fn: Optional[Callable[[Path, Path], bool]] = None,
    ) -> bool:
        for mf in manifest.files:
            src = src_root / mf["path"]
            dst = dst_root / mf["path"]
            dst.parent.mkdir(parents=True, exist_ok=True)
            if reflink_fn is not None:
                if not reflink_fn(src, dst):
                    return False
                continue
            try:
                src_fd = os.open(src, os.O_RDONLY | _NOFOLLOW)
                try:
                    dst_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o444)
                    try:
                        fcntl.ioctl(dst_fd, _FICLONE, src_fd)
                    finally:
                        os.close(dst_fd)
                finally:
                    os.close(src_fd)
            except OSError:
                return False
        return True

    @staticmethod
    def _hardlink_tree(manifest: SnapshotManifest, src_root: Path, dst_root: Path) -> bool:
        for mf in manifest.files:
            src = src_root / mf["path"]
            dst = dst_root / mf["path"]
            dst.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.link(src, dst)
            except OSError:
                return False
        return True

    @staticmethod
    def _copy_tree(manifest: SnapshotManifest, src_root: Path, dst_root: Path) -> None:
        for mf in manifest.files:
            src = src_root / mf["path"]
            dst = dst_root / mf["path"]
            dst.parent.mkdir(parents=True, exist_ok=True)
            try:
                shutil.copyfile(src, dst)
            except OSError as exc:
                if exc.errno == errno.ENOSPC:
                    raise SnapshotDriftError(f"ENOSPC during shared snapshot copy: {mf['path']}") from exc
                raise

    @staticmethod
    def _lock_and_verify_readonly(manifest: SnapshotManifest, snap_root: Path) -> bool:
        for mf in manifest.files:
            fpath = snap_root / mf["path"]
            st_mode = fpath.stat().st_mode
            os.chmod(fpath, st_mode & ~0o222)
            verified_mode = fpath.stat().st_mode
            if verified_mode & 0o222:
                return False
        return True
