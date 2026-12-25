"""Atomic two-phase artifact publishing and idempotent multi-generation tracking (v2.1).

Aligned with SOFTWARE_DESIGN_V2_1.md §4.5, §5.3 and SWR21-013:
- File-first durability: write `.tmp` -> `flush` + `os.fsync` -> `os.replace` -> dir `fsync`.
- Idempotent SQLite `artifacts` tracking keyed by `(run_id, relative_path, report_generation_id)`
  and cleans superseded/partial entries cleanly without mixing generation remnants.
- Rejects relative path traversal (`PathEscapeError`).
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import uuid
from pathlib import Path
from typing import Any, Dict, Optional

from auditkit.contracts.errors import LedgerCorruptError, PathEscapeError, StorageError
from auditkit.ledger.event_store import EventStore


def _validate_relpath(relpath: str) -> str:
    if not relpath or not isinstance(relpath, str) or "\0" in relpath or "\\" in relpath or relpath.startswith("/"):
        raise PathEscapeError(f"Unsafe artifact relative path: {relpath!r}")
    parts = relpath.split("/")
    for p in parts:
        if not p or p in (".", ".."):
            raise PathEscapeError(f"Forbidden traversal segment in artifact path: {relpath!r}")
    return "/".join(parts)


def _infer_artifact_layer(relpath: str) -> str:
    if relpath == "skill-review/portable.json":
        return "B2"
    first = relpath.split("/", 1)[0]
    if first in {"report", "skill-review"}:
        return "B1"
    # Conservative default: unknown top-level paths stay Layer A (never downgraded to B1).
    return "A"


class ArtifactManager:
    """Manages Layer A/B1/B2 artifacts under `<run-dir>` with fsync atomic rename."""

    def __init__(self, run_dir: str | Path, conn: sqlite3.Connection) -> None:
        self.run_dir = Path(os.path.realpath(os.path.abspath(str(run_dir))))
        self.conn = conn
        self.events = EventStore(conn)

    def publish_artifact(
        self,
        run_id: str,
        kind: str,
        relative_path: str,
        content_bytes: bytes,
        *,
        generation: Optional[str] = None,
        report_generation_id: int = 0,
        layer: Optional[str] = None,
        in_tx: bool = False,
        emit_event: bool = True,
    ) -> Dict[str, Any]:
        """Atomically write artifact file via fsync + rename and record idempotent DB metadata."""
        rel = _validate_relpath(relative_path)
        artifact_layer = _infer_artifact_layer(rel) if layer is None else layer
        dest_path = (self.run_dir / rel).resolve()
        try:
            dest_path.relative_to(self.run_dir)
        except ValueError as exc:
            raise PathEscapeError(f"Artifact path escapes run_dir: {relative_path}") from exc

        dest_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = dest_path.parent / f".{dest_path.name}.{uuid.uuid4().hex[:8]}.tmp"

        sha256_hex = hashlib.sha256(content_bytes).hexdigest()
        size_bytes = len(content_bytes)
        gen_int = int(report_generation_id)
        gen_str = str(generation if generation is not None else gen_int)

        try:
            with open(tmp_path, "wb") as f:
                f.write(content_bytes)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, dest_path)
            dir_fd = os.open(dest_path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError as exc:
            tmp_path.unlink(missing_ok=True)
            raise StorageError(f"Artifact write failed: {exc}") from exc
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

        artifact_id = f"art-{sha256_hex[:12]}-{uuid.uuid4().hex[:6]}"
        if not in_tx:
            self.conn.execute("BEGIN IMMEDIATE;")
        try:
            # Idempotent clean replacement per (run_id, relative_path)
            self.conn.execute(
                "DELETE FROM artifacts WHERE run_id = ? AND relative_path = ?",
                (run_id, rel),
            )
            self.conn.execute(
                """
                INSERT INTO artifacts (
                    artifact_id, run_id, kind, layer, relative_path,
                    sha256, size_bytes, report_generation_id, generation
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (artifact_id, run_id, kind, artifact_layer, rel, sha256_hex, size_bytes, gen_int, gen_str),
            )
            if emit_event:
                self.events.append_event(
                    run_id,
                    "artifact_published",
                    {
                        "artifact_id": artifact_id,
                        "relative_path": rel,
                        "report_generation_id": gen_int,
                        "layer": artifact_layer,
                        "sha256": sha256_hex,
                    },
                    in_tx=True,
                )
            if not in_tx:
                self.conn.execute("COMMIT;")
        except Exception as exc:
            if not in_tx:
                try:
                    self.conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            if isinstance(exc, sqlite3.DatabaseError):
                raise LedgerCorruptError(f"Failed indexing artifact '{rel}': {exc}") from exc
            raise

        return {
            "artifact_id": artifact_id,
            "run_id": run_id,
            "kind": kind,
            # The PERSISTED layer is the path-derived artifact_layer (also what
            # the event payload carries); returning the raw `layer` argument
            # here used to report None even after derivation.
            "layer": artifact_layer,
            "relative_path": rel,
            "sha256": sha256_hex,
            "size_bytes": size_bytes,
            "report_generation_id": gen_int,
        }

    def get_artifact_by_id(self, run_id: str, artifact_id: str) -> Optional[Dict[str, Any]]:
        """Lookup published artifact strictly by primary key `artifact_id` (used by MCP `read_artifact`)."""
        row = self.conn.execute(
            """
            SELECT artifact_id, run_id, kind, layer, relative_path, sha256, size_bytes, report_generation_id
            FROM artifacts
            WHERE run_id = ? AND artifact_id = ?
            """,
            (run_id, artifact_id),
        ).fetchone()
        if row is None:
            return None
        return dict(row)

    def _artifact_disk_candidates(self, rel: str, generation: Optional[str]) -> list:
        """Authoritative-first disk candidates for a registered artifact (`A2`).

        When a committed generation directory exists on disk it is the sole
        authoritative copy (no per-file fallback to legacy fixed paths that
        could mix generations). Legacy fixed paths are used only for runs
        published before the generation-dir layout."""
        if generation:
            gen_root = self.run_dir / "report" / "generations" / str(generation)
            if gen_root.is_dir():
                return [gen_root / rel]
        return [self.run_dir / rel]

    def read_published_bytes(self, run_id: str, artifact_id: str) -> bytes:
        """Read published artifact contents ONLY by registered `artifact_id`, verifying SHA-256."""
        meta = self.get_artifact_by_id(run_id, artifact_id)
        if meta is None:
            raise PathEscapeError(
                f"Artifact '{artifact_id}' is not published for run '{run_id}'; arbitrary file reads rejected"
            )
        rel = _validate_relpath(str(meta["relative_path"]))
        gen_row = self.conn.execute(
            "SELECT generation FROM artifacts WHERE run_id = ? AND artifact_id = ?",
            (run_id, artifact_id),
        ).fetchone()
        fpath = None
        for cand in self._artifact_disk_candidates(rel, gen_row["generation"] if gen_row else None):
            resolved = cand.resolve()
            try:
                resolved.relative_to(self.run_dir)
            except ValueError as exc:
                raise PathEscapeError(f"Published artifact path escapes run_dir: {rel}") from exc
            if resolved.is_file():
                fpath = resolved
                break
        if fpath is None:
            raise LedgerCorruptError(f"Published artifact '{rel}' missing on disk")
        content = fpath.read_bytes()
        if hashlib.sha256(content).hexdigest() != meta["sha256"]:
            raise LedgerCorruptError(f"Published artifact '{rel}' failed SHA-256 integrity verification")
        return content

    def verify_artifacts(self, run_id: str) -> None:
        """Verify all published artifacts match their recorded SHA-256 and byte length."""
        rows = self.conn.execute(
            "SELECT relative_path, sha256, size_bytes, generation FROM artifacts WHERE run_id = ?",
            (run_id,),
        ).fetchall()
        for r in rows:
            rel = _validate_relpath(str(r["relative_path"]))
            data = None
            for cand in self._artifact_disk_candidates(rel, r["generation"]):
                resolved = cand.resolve()
                try:
                    resolved.relative_to(self.run_dir)
                except ValueError as exc:
                    raise PathEscapeError(f"Published artifact path escapes run_dir: {rel}") from exc
                if resolved.is_file():
                    data = resolved.read_bytes()
                    break
            if data is None:
                raise LedgerCorruptError(f"Published artifact missing: {rel}")
            if len(data) != int(r["size_bytes"]) or hashlib.sha256(data).hexdigest() != r["sha256"]:
                raise LedgerCorruptError(f"Published artifact corrupted/modified: {rel}")

    def cleanup_orphaned_temps(self) -> int:
        """Delete orphaned hidden `*.tmp` / `.tmp-*` staging files outside `snapshot/`."""
        removed = 0
        seen: set = set()
        snapshot_root = (self.run_dir / "snapshot").resolve()
        for pattern in ("*.tmp", ".tmp-*"):
            for p in self.run_dir.rglob(pattern):
                if p in seen:
                    continue
                seen.add(p)
                try:
                    resolved = p.resolve()
                    if resolved == snapshot_root or snapshot_root in resolved.parents:
                        continue
                except OSError:
                    continue
                if p.is_file() and not p.is_symlink():
                    try:
                        p.unlink()
                        removed += 1
                    except OSError:
                        pass
        return removed

    def register_staged_artifact(
        self,
        run_id: str,
        kind: str,
        relative_path: str,
        content: bytes,
        *,
        layer: str = "B1",
        generation: Optional[str] = None,
        report_generation_id: int = 1,
    ) -> str:
        """Idempotently register an already atomically-staged artifact row in the ledger.

        Keeps SQLite artifacts metadata ownership strictly inside ``ledger/artifacts.py``
        so callers such as ``reporting.generator`` never issue direct DB writes after
        running their own multi-file atomic commit protocol.
        """
        clean_rel = _validate_relpath(relative_path)
        candidates = self._artifact_disk_candidates(clean_rel, generation)
        if not any(c.resolve().is_file() for c in candidates if str(c.resolve()).startswith(str(self.run_dir) + os.sep)):
            raise LedgerCorruptError(
                f"Cannot register staged artifact '{clean_rel}': file missing on disk for generation '{generation}'"
            )
        digest = hashlib.sha256(content).hexdigest()
        artifact_id = f"art-{uuid.uuid4().hex[:12]}"
        self.conn.execute(
            "DELETE FROM artifacts WHERE run_id = ? AND relative_path = ?",
            (run_id, clean_rel),
        )
        self.conn.execute(
            """
            INSERT INTO artifacts (
                artifact_id, run_id, kind, layer, relative_path,
                sha256, size_bytes, report_generation_id, generation
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                artifact_id,
                run_id,
                kind,
                layer,
                clean_rel,
                digest,
                len(content),
                int(report_generation_id),
                generation,
            ),
        )
        self.events.append_event(
            run_id,
            "artifact_published",
            {
                "artifact_id": artifact_id,
                "relative_path": clean_rel,
                "report_generation_id": int(report_generation_id),
                "layer": layer,
                "sha256": digest,
            },
            in_tx=True,
        )
        return artifact_id
