"""Snapshot manifest model, canonical root hash, and integrity verification.

Aligned with SOFTWARE_DESIGN_V2_1.md §4.3 and SWR21-007:
- Length-prefixed canonical UTF-8 sorted SHA-256 root_hash.
- Dual denominators: `snapshot_total` and `plan_scoped_total`.
- Streaming `Manifest.verify(snapshot_root)` catching missing, added, or side-written files.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from auditkit.contracts.errors import SnapshotDriftError

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
VERIFY_CHUNK_BYTES = 65536


def compute_root_hash(files: List[Dict[str, Any]]) -> str:
    """Compute deterministic root SHA-256 over UTF-8 sorted file entries."""
    sorted_files = sorted(files, key=lambda f: str(f["path"]).encode("utf-8"))
    hasher = hashlib.sha256()
    for f in sorted_files:
        p = str(f["path"])
        t = str(f.get("file_type", "regular"))
        b = str(f["bytes"])
        s = str(f["sha256"])
        entry_str = f"{len(p.encode('utf-8'))}:{p}:{len(t.encode('utf-8'))}:{t}:{b}:{s}\n"
        hasher.update(entry_str.encode("utf-8"))
    return hasher.hexdigest()


class SnapshotManifest:
    """Immutable content-addressed snapshot manifest supporting verification and dual denominators."""

    def __init__(
        self,
        snapshot_id: str,
        files: List[Dict[str, Any]],
        excluded: List[Dict[str, Any]],
        collection_assumptions: Optional[List[str]] = None,
        root_hash: Optional[str] = None,
        gaps: Optional[List[Dict[str, Any]]] = None,
        source_control: Optional[Dict[str, Any]] = None,
        drift_detected: bool = False,
        denominators: Optional[Dict[str, int]] = None,
        mount_info: Optional[Dict[str, Any]] = None,
        created_at: Optional[str] = None,
    ) -> None:
        self.snapshot_id = snapshot_id
        self.files = list(files)
        self.excluded = list(excluded)
        self.gaps = list(gaps or [])
        self.source_control = dict(source_control or {"status": "unknown"})
        self.drift_detected = bool(drift_detected)
        self.collection_assumptions = list(
            collection_assumptions
            or [
                "Source tree remained stable during collection window",
                "Symlinks not traversed outside target root",
            ]
        )
        self.hash_algorithm = "sha256"
        self.root_hash = root_hash or compute_root_hash(self.files)
        snap_total = len(self.files)
        snap_lines = sum(int(f.get("line_count", 0)) for f in self.files)
        self.denominators = dict(
            denominators
            or {
                "snapshot_total": snap_total,
                "plan_scoped_total": snap_total,
                "snapshot_lines": snap_lines,
                "plan_scoped_lines": snap_lines,
            }
        )
        self.mount_info = dict(mount_info) if mount_info else None
        self.created_at = created_at or datetime.datetime.now(datetime.timezone.utc).isoformat()

    def verify(self, snapshot_root: str | Path) -> None:
        """Verify every file on disk matches recorded SHA-256/bytes and root_hash (`SnapshotDriftError`)."""
        root = Path(os.path.realpath(os.path.abspath(str(snapshot_root))))
        if not root.is_dir():
            raise SnapshotDriftError(f"Snapshot root directory missing: {snapshot_root}")

        recomputed_root = compute_root_hash(self.files)
        if recomputed_root != self.root_hash:
            raise SnapshotDriftError(
                f"Manifest root_hash mismatch (recorded={self.root_hash}, recomputed={recomputed_root})",
                details={"recorded": self.root_hash, "recomputed": recomputed_root},
            )

        manifest_paths: Dict[str, Dict[str, Any]] = {f["path"]: f for f in self.files}
        drifted: List[str] = []

        for relpath, mf in sorted(manifest_paths.items()):
            candidate = root / relpath
            if candidate.is_symlink() or not candidate.is_file():
                drifted.append(relpath)
                continue
            try:
                resolved = Path(os.path.realpath(candidate))
                resolved.relative_to(root)
                fd = os.open(candidate, os.O_RDONLY | _NOFOLLOW)
            except (OSError, ValueError):
                drifted.append(relpath)
                continue

            hasher = hashlib.sha256()
            size = 0
            try:
                while True:
                    chunk = os.read(fd, VERIFY_CHUNK_BYTES)
                    if not chunk:
                        break
                    size += len(chunk)
                    hasher.update(chunk)
            except OSError:
                drifted.append(relpath)
                continue
            finally:
                os.close(fd)

            if size != int(mf["bytes"]) or hasher.hexdigest() != mf["sha256"]:
                drifted.append(relpath)

        # Also check no un-manifested side files were injected into the snapshot
        for walk_root, _dirs, walk_files in os.walk(root):
            for fname in walk_files:
                fpath = Path(walk_root) / fname
                rel = fpath.relative_to(root).as_posix()
                if rel == "manifest.json" and not fpath.is_symlink():
                    continue
                if rel not in manifest_paths:
                    drifted.append(rel)

        if drifted:
            raise SnapshotDriftError(
                f"Snapshot integrity check failed across {len(drifted)} file(s): {drifted[:10]}",
                details={"drifted_files": sorted(set(drifted))[:50], "snapshot_id": self.snapshot_id},
            )

    def with_mount_info(self, mount_info: Dict[str, Any]) -> SnapshotManifest:
        return SnapshotManifest(
            snapshot_id=self.snapshot_id,
            files=self.files,
            excluded=self.excluded,
            collection_assumptions=self.collection_assumptions,
            root_hash=self.root_hash,
            gaps=self.gaps,
            source_control=self.source_control,
            drift_detected=self.drift_detected,
            denominators=self.denominators,
            mount_info=mount_info,
            created_at=self.created_at,
        )

    def to_dict(self) -> Dict[str, Any]:
        clean_files: List[Dict[str, Any]] = []
        allowed_file_keys = {
            "path",
            "sha256",
            "bytes",
            "line_count",
            "encoding",
            "component",
            "language",
            "is_binary",
            "surface_class",
            "framework_role",
        }
        for f in self.files:
            clean_files.append({k: v for k, v in f.items() if k in allowed_file_keys})

        clean_excluded: List[Dict[str, Any]] = []
        for ex in self.excluded:
            item = {"path": str(ex.get("path", "")), "reason": str(ex.get("reason", ""))}
            if ex.get("rule"):
                item["rule"] = str(ex["rule"])
            else:
                item["rule"] = "exclusion_rule"
            clean_excluded.append(item)

        clean_gaps: List[Dict[str, Any]] = []
        for g in self.gaps:
            kind = str(g.get("kind") or g.get("reason") or "snapshot_gap")
            reason = str(g.get("reason") or kind)
            msg = str(g.get("message") or g.get("detail") or reason or kind)
            gap_obj: Dict[str, Any] = {"kind": kind, "reason": reason, "message": msg}
            if g.get("detail"):
                gap_obj["detail"] = str(g["detail"])
            if g.get("path"):
                gap_obj["path"] = str(g["path"])
            clean_gaps.append(gap_obj)

        out: Dict[str, Any] = {
            "schema_version": "2.1",
            "snapshot_id": self.snapshot_id,
            "hash_algorithm": self.hash_algorithm,
            "root_hash": self.root_hash,
            "files": clean_files,
            "excluded": clean_excluded,
            "denominators": dict(self.denominators),
            "collection_assumptions": list(self.collection_assumptions),
            "gaps": clean_gaps,
            "source_control": {
                k: v
                for k, v in (self.source_control or {}).items()
                if k in ("status", "vcs", "head", "dirty", "details", "reason")
            },
            "drift_detected": self.drift_detected,
            "created_at": self.created_at,
        }
        if self.mount_info:
            out["mount_info"] = dict(self.mount_info)
        return out

    def save_json(self, output_path: str) -> None:
        # SDR21-001: the frozen manifest is a produced contract payload -- it
        # MUST pass the authoritative snapshot_manifest schema before any
        # bytes land on disk (no dead contract: violations fail the freeze).
        from auditkit.contracts.schema_validator import SchemaValidator, load_schema
        from auditkit.contracts.errors import ValidationRejected

        payload = self.to_dict()
        violations = SchemaValidator(load_schema("snapshot_manifest")).validate(payload)
        if violations:
            raise ValidationRejected(
                "snapshot manifest rejected by snapshot_manifest.schema.json: "
                + "; ".join(str(v) for v in violations[:3]),
                violations=violations,
            )
        out_path = Path(output_path)
        tmp_path = out_path.with_name(f".{out_path.name}.tmp-{os.getpid()}")
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, out_path)

    @classmethod
    def load_json(cls, input_path: str) -> SnapshotManifest:
        with open(input_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return cls(
            snapshot_id=data["snapshot_id"],
            files=data["files"],
            excluded=data["excluded"],
            collection_assumptions=data.get("collection_assumptions"),
            root_hash=data.get("root_hash"),
            gaps=data.get("gaps"),
            source_control=data.get("source_control"),
            drift_detected=bool(data.get("drift_detected", False)),
            denominators=data.get("denominators"),
            mount_info=data.get("mount_info"),
            created_at=data.get("created_at"),
        )


Manifest = SnapshotManifest
