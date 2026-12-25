"""Three-root path validation and local POSIX filesystem checks.

Aligned with SOFTWARE_DESIGN_V2_1.md §4.3 and SWR21-006:
- Rejects traversal, null bytes, backslashes, leading slashes (`PathEscapeError`).
- Enforces three-root physical separation: target, skill_dir, run_dir never overlap.
- Rejects non-local POSIX filesystems such as NFS/SMB/CIFS (`FsUnsupportedError`).
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional, Tuple

from auditkit.contracts.errors import FsUnsupportedError, PathEscapeError

NON_LOCAL_FS_TYPES = frozenset(
    {
        "nfs",
        "nfs4",
        "cifs",
        "smbfs",
        "smb3",
        "sshfs",
        "fuse.sshfs",
        "fuse.rclone",
        "glusterfs",
        "ceph",
        "ncpfs",
        "davfs",
        "afpfs",
    }
)


def validate_canonical_relpath(relpath: str) -> str:
    """Validate and normalize a canonical relative snapshot path."""
    if not relpath or not isinstance(relpath, str):
        raise PathEscapeError("Path must be a non-empty string")
    if "\0" in relpath:
        raise PathEscapeError("Null bytes prohibited in path")
    if "\\" in relpath:
        raise PathEscapeError("Backslashes prohibited in canonical relative paths")
    if relpath.startswith("/"):
        raise PathEscapeError("Absolute paths prohibited in canonical relative paths")

    parts = relpath.split("/")
    for part in parts:
        if not part or part == "." or part == "..":
            raise PathEscapeError(f"Forbidden path traversal segment: {part!r} in {relpath!r}")
    return "/".join(parts)


def detect_filesystem_type(
    path: str | Path,
    *,
    mounts_file: Path = Path("/proc/self/mounts"),
) -> str:
    """Resolve the mounted filesystem type (e.g. 'ext4', 'tmpfs', 'nfs') for `path`."""
    resolved = os.path.realpath(os.path.abspath(str(path)))
    if not mounts_file.is_file():
        return "unknown"
    best_mount = ""
    best_fs = "unknown"
    try:
        lines = mounts_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return "unknown"

    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        mount_point = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), parts[1])
        fs_type = parts[2].lower()
        norm_mount = os.path.normpath(mount_point)
        if resolved == norm_mount or (
            norm_mount == "/" or resolved.startswith(norm_mount.rstrip("/") + "/")
        ):
            if len(norm_mount) >= len(best_mount):
                best_mount = norm_mount
                best_fs = fs_type
    return best_fs


def ensure_local_posix_fs(
    path: str | Path,
    *,
    mounts_file: Path = Path("/proc/self/mounts"),
    fs_type_override: Optional[str] = None,
) -> str:
    """Ensure `path` resides on a local POSIX filesystem (blocking NFS/SMB/FUSE network mounts)."""
    fs_type = (fs_type_override or detect_filesystem_type(path, mounts_file=mounts_file)).lower()
    if fs_type in NON_LOCAL_FS_TYPES:
        raise FsUnsupportedError(
            f"Unsupported non-local POSIX filesystem '{fs_type}' for '{path}'; "
            "snapshots and SQLite WAL require a local filesystem",
            details={"path": str(path), "fs_type": fs_type},
        )
    return fs_type


def validate_three_roots(
    target: str,
    skill_dir: str,
    run_dir: str,
    *,
    mounts_file: Path = Path("/proc/self/mounts"),
    run_fs_type_override: Optional[str] = None,
) -> Tuple[Path, Path, Path]:
    """Enforce strict physical non-overlap between target, skill_dir, and run_dir."""
    target_path = Path(os.path.realpath(os.path.abspath(target)))
    skill_path = Path(os.path.realpath(os.path.abspath(skill_dir)))
    run_path = Path(os.path.realpath(os.path.abspath(run_dir)))

    if not target_path.exists() or not target_path.is_dir():
        raise PathEscapeError(f"Target directory does not exist or is not a directory: {target}")

    roots = [("target", target_path), ("skill_dir", skill_path), ("run_dir", run_path)]
    for i in range(len(roots)):
        for j in range(i + 1, len(roots)):
            name_a, path_a = roots[i]
            name_b, path_b = roots[j]
            if path_a == path_b:
                raise PathEscapeError(
                    f"Path separation violation: {name_a} and {name_b} resolve to the same directory ({path_a})"
                )
            for outer_name, outer_p, inner_name, inner_p in (
                (name_a, path_a, name_b, path_b),
                (name_b, path_b, name_a, path_a),
            ):
                try:
                    inner_p.relative_to(outer_p)
                    raise PathEscapeError(
                        f"Path separation violation: {inner_name} ({inner_p}) is inside {outer_name} ({outer_p})"
                    )
                except ValueError:
                    pass

    ensure_local_posix_fs(run_path, mounts_file=mounts_file, fs_type_override=run_fs_type_override)
    return target_path, skill_path, run_path


def check_symlink_safety(target_root: Path, file_path: Path) -> bool:
    """Return True if resolved `file_path` stays strictly inside `target_root`."""
    try:
        resolved = file_path.resolve(strict=False)
        resolved.relative_to(target_root.resolve())
        return True
    except (ValueError, RuntimeError):
        return False
