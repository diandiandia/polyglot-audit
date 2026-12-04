"""Unified exception hierarchy and exit code mapping for polyglot-audit v2.1.

Aligned with SOFTWARE_DESIGN_V2_1.md §2.2 & §6 and SWR21-004:
- Exit Code 1: Internal failure / ledger corruption / snapshot drift
- Exit Code 2: Usage, configuration, schema load, registry, or version mismatch
- Exit Code 3: Run state, lock held, stale attempt, content conflict, or budget exhausted
- Exit Code 4: Schema/semantic validation rejected or gate failed
- Exit Code 5: Environment, three-root escape, unsupported filesystem, probe, host auth, or sandbox unavailable
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional


ERROR_CODE_TO_EXIT_CODE: Dict[str, int] = {
    # Exit Code 1: internal / corrupt / snapshot drift
    "LEDGER_CORRUPT": 1,
    "SNAPSHOT_DRIFT": 1,
    "STORAGE_ERROR": 1,
    "CORRUPT_RUN": 1,
    "SNAPSHOT_INCONSISTENT": 1,
    # Exit Code 2: usage / config / version mismatch / schema load / registry
    "VERSION_MISMATCH": 2,
    "SCHEMA_LOAD_ERROR": 2,
    "UNSUPPORTED_SCHEMA": 2,
    "INVALID_INPUT": 2,
    "LIMIT_EXCEEDED": 2,
    "REGISTRY_UNREGISTERED": 2,
    # Exit Code 3: state / lock / idempotency / budget conflict
    "INVALID_STATE": 3,
    "LOCK_HELD": 3,
    "STALE_ATTEMPT": 3,
    "CONTENT_CONFLICT": 3,
    "IDEMPOTENCY_CONFLICT": 3,
    "BUDGET_EXHAUSTED": 3,
    # Exit Code 4: validation / gate rejected
    "VALIDATION_REJECTED": 4,
    "GATE_FAILED": 4,
    # Exit Code 5: env / three-root isolation / probe / host auth / sandbox
    "PATH_ESCAPE": 5,
    "PATH_SAFE_VIOLATION": 5,
    "PATH_UNSAFE": 5,
    "FS_UNSUPPORTED": 5,
    "PROBE_REFUSED": 5,
    "SANDBOX_UNAVAILABLE": 5,
    "HOST_AUTH_ERROR": 5,
    "CIRCUIT_OPEN": 5,
    "HOST_FAILURE": 5,
    "CAPABILITY_UNAVAILABLE": 5,
    "SAFETY_APPROVAL_REQUIRED": 5,
    "USAGE_UNKNOWN": 5,
}


class AuditError(Exception):
    """Base error for all polyglot-audit domain and boundary failures."""

    error_code: str = "LEDGER_CORRUPT"
    retryable: bool = False

    def __init__(
        self,
        message: str,
        *,
        details: Optional[Dict[str, Any]] = None,
        retryable: Optional[bool] = None,
        error_code: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.details = dict(details or {})
        if retryable is not None:
            self.retryable = retryable
        if error_code is not None:
            self.error_code = error_code

    @property
    def exit_code(self) -> int:
        """Return CLI exit code (1..5) mapped from this error's code."""
        return ERROR_CODE_TO_EXIT_CODE.get(self.error_code, 1)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize error to structured dictionary matching run_state $defs/error."""
        return {
            "code": self.error_code,
            "message": self.message,
            "retryable": self.retryable,
            "details": self.details,
        }


# --- Exit Code 1: Internal / Corrupt / Snapshot Drift ---


class LedgerCorruptError(AuditError):
    """SQLite ledger or projection table integrity failure (recoverable only via --salvage)."""

    error_code = "LEDGER_CORRUPT"
    retryable = False


class SnapshotDriftError(AuditError):
    """Target changed during capture, out of space on capture, or shared mount tampered."""

    error_code = "SNAPSHOT_DRIFT"
    retryable = False


# --- Exit Code 2: Usage / Config / Version Mismatch / Schema Load / Registry ---


class VersionMismatchError(AuditError):
    """Run schema_version, skill_version, or knowledge_version is unsupported (silent migration forbidden)."""

    error_code = "VERSION_MISMATCH"
    retryable = False


class SchemaLoadError(AuditError):
    """Schema file missing, malformed JSON, or contains unsupported non-x-* keyword."""

    error_code = "SCHEMA_LOAD_ERROR"
    retryable = False


class InvalidInputError(AuditError):
    """User input, CLI argument, or payload shape validation failure."""

    error_code = "INVALID_INPUT"
    retryable = False


class LimitExceededError(AuditError):
    """Configured structural boundary or resource limit exceeded."""

    error_code = "LIMIT_EXCEEDED"
    retryable = False


class RegistryUnregisteredError(AuditError):
    """Unregistered schema, domain event type, or external probe tool/flag encountered."""

    error_code = "REGISTRY_UNREGISTERED"
    retryable = False


# --- Exit Code 3: State / Lock / Attempt / Content Conflict / Budget ---


class StateError(AuditError):
    """Illegal Run/Task FSM state or disallowed transition."""

    error_code = "INVALID_STATE"
    retryable = False


class LockHeldError(AuditError):
    """Active exclusive run lock held by another live process."""

    error_code = "LOCK_HELD"
    retryable = False

    def __init__(
        self,
        message: str,
        *,
        holder_pid: Optional[int] = None,
        lock_kind: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        retryable: Optional[bool] = None,
    ) -> None:
        merged = dict(details or {})
        if holder_pid is not None:
            merged["holder_pid"] = holder_pid
        if lock_kind is not None:
            merged["lock_kind"] = lock_kind
        super().__init__(message, details=merged, retryable=retryable)
        self.holder_pid = holder_pid
        self.lock_kind = lock_kind


class StaleAttemptError(AuditError):
    """Submission references an expired or superseded attempt generation."""

    error_code = "STALE_ATTEMPT"
    retryable = False


class ContentConflictError(AuditError):
    """Same attempt_id or task_key reused with conflicting canonical SHA-256 payload."""

    error_code = "CONTENT_CONFLICT"
    retryable = False


class BudgetExhaustedError(AuditError):
    """Isolated task bucket quota exhausted."""

    error_code = "BUDGET_EXHAUSTED"
    retryable = False

    def __init__(
        self,
        message: str,
        *,
        bucket: Optional[str] = None,
        dimension: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        retryable: Optional[bool] = None,
    ) -> None:
        merged = dict(details or {})
        if bucket is not None:
            merged["bucket"] = bucket
        if dimension is not None:
            merged["dimension"] = dimension
        super().__init__(message, details=merged, retryable=retryable)
        self.bucket = bucket
        self.dimension = dimension


# --- Exit Code 4: Validation / Gate Rejected ---


class ValidationRejected(AuditError):
    """Schema or domain semantic validation returned non-empty Violation list (raw logged to validation.json)."""

    error_code = "VALIDATION_REJECTED"
    retryable = True

    def __init__(
        self,
        message: str,
        *,
        violations: Optional[List[Any]] = None,
        validation_path: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        retryable: Optional[bool] = None,
    ) -> None:
        serialized: List[Dict[str, Any]] = []
        for v in violations or []:
            if hasattr(v, "to_dict"):
                serialized.append(v.to_dict())
            elif isinstance(v, dict):
                serialized.append(dict(v))
            else:
                serialized.append({"path": "$", "message": str(v), "rule_id": "validation"})
        merged = dict(details or {})
        if serialized:
            merged["violations"] = serialized
        if validation_path:
            merged["validation_path"] = str(validation_path)
        super().__init__(message, details=merged, retryable=True if retryable is None else retryable)
        self.violations = list(violations or [])
        self.validation_path = validation_path


class GateFailedError(AuditError):
    """Programmatic G0-G4 gate check did not pass."""

    error_code = "GATE_FAILED"
    retryable = False


# --- Exit Code 5: Environment / Three-Root Isolation / Probe / Host Auth / Sandbox ---


class PathEscapeError(AuditError):
    """Three-root separation violation, symlink escape, or path traversal rejected."""

    error_code = "PATH_ESCAPE"
    retryable = False


class FsUnsupportedError(AuditError):
    """Non-local or unsupported POSIX filesystem (e.g., NFS/SMB) rejected for run/snapshot storage."""

    error_code = "FS_UNSUPPORTED"
    retryable = False


class ProbeRefusedError(AuditError):
    """External syntax probe profile rejected by ProbeRegistry security invariants."""

    error_code = "PROBE_REFUSED"
    retryable = False


class SandboxUnavailableError(AuditError):
    """S4 dynamic proof OS sandbox preconditions are not satisfied; maintain E2."""

    error_code = "SANDBOX_UNAVAILABLE"
    retryable = False


class HostFailureError(AuditError):
    """External host adapter runtime failure."""

    error_code = "HOST_FAILURE"
    retryable = True


class HostAuthError(HostFailureError):
    """Deterministic host CLI authentication/authorization error (non-retryable)."""

    error_code = "HOST_AUTH_ERROR"
    retryable = False


class CircuitOpenError(HostFailureError):
    """Repeated host execution failures tripped circuit breaker (Run -> paused)."""

    error_code = "CIRCUIT_OPEN"
    retryable = False

    def __init__(
        self,
        message: str,
        *,
        details: Optional[Dict[str, Any]] = None,
        retryable: Optional[bool] = False,
    ) -> None:
        super().__init__(message, details=details, retryable=retryable)
        self.breaker_tripped = True


class SafetyApprovalRequiredError(HostFailureError):
    """Host isolation posture is not enforced and safety_acceptance.user_approved is false."""

    error_code = "SAFETY_APPROVAL_REQUIRED"
    retryable = True


# --- Transitional compatibility aliases (cleared across M1-M3 call-site updates) ---


StorageError = LedgerCorruptError
CorruptRunError = LedgerCorruptError
InvalidStateError = StateError


def get_exit_code(err: BaseException) -> int:
    """Resolve CLI process exit code (1..5) for an exception instance."""
    if isinstance(err, AuditError):
        return err.exit_code
    return 1
