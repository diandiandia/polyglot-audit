"""Nullable telemetry usage record parsing and ledger storage (v2.1).

Aligned with SOFTWARE_DESIGN_V2_1.md §4.5, §7 and SWR21-013:
- Validates against `worker_result.schema.json` `$defs/usage` rules.
- Unavailable telemetry records `None` (`null`) + explicit `reason` — never fabricated `0`.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Optional

from auditkit.contracts.errors import InvalidInputError, SchemaLoadError
from auditkit.contracts.types import Usage


class UsageRecord:
    """Normalized usage telemetry entry (supporting `null` when unavailable)."""

    def __init__(
        self,
        attempt_id: str,
        dimension: str,
        availability: str,
        value: Optional[int],
        unit: str,
        source: str,
        reason: Optional[str] = None,
        schema_version: str = "2.1",
        input_tokens: Optional[int] = None,
        output_tokens: Optional[int] = None,
    ) -> None:
        self.schema_version = schema_version
        self.attempt_id = attempt_id
        self.dimension = dimension
        self.availability = availability
        self.value = value
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens
        self.unit = unit
        self.source = source
        self.reason = reason

    def to_storage_tuple(self, run_id: str, recorded_at: str) -> tuple:
        return (
            self.attempt_id,
            run_id,
            self.dimension,
            self.availability,
            self.value,
            self.input_tokens,
            self.output_tokens,
            self.unit,
            self.source,
            self.reason,
            self.schema_version,
            recorded_at,
        )

    def to_dict(self) -> Usage:
        d: Usage = {
            "schema_version": self.schema_version,
            "attempt_id": self.attempt_id,
            "dimension": self.dimension,
            "availability": self.availability,  # type: ignore[typeddict-item]
            "value": self.value,
            "unit": self.unit,
            "source": self.source,
        }
        if self.input_tokens is not None or self.availability == "unavailable":
            d["input_tokens"] = self.input_tokens
        if self.output_tokens is not None or self.availability == "unavailable":
            d["output_tokens"] = self.output_tokens
        if self.reason is not None:
            d["reason"] = self.reason
        return d


def parse_usage(data: Any) -> UsageRecord:
    """Validate and coerce raw dict into `UsageRecord` (`null` allowed ONLY when unavailable+reason)."""
    if not isinstance(data, dict):
        raise InvalidInputError("usage record must be an object")

    sv = str(data.get("schema_version") or "2.1")
    if sv not in ("2.1",):
        raise SchemaLoadError(f"Unsupported usage schema_version '{sv}'; expected '2.1'")

    attempt_id = data.get("attempt_id")
    dimension = data.get("dimension")
    availability = data.get("availability")
    unit = data.get("unit")
    source = data.get("source")
    reason = data.get("reason")
    value = data.get("value")
    in_tok = data.get("input_tokens")
    out_tok = data.get("output_tokens")

    for req_name, req_val in (
        ("attempt_id", attempt_id),
        ("dimension", dimension),
        ("availability", availability),
        ("unit", unit),
        ("source", source),
    ):
        if not isinstance(req_val, str) or not req_val.strip():
            raise InvalidInputError(f"usage.{req_name} must be a non-empty string")

    if availability not in ("exact", "estimated", "unavailable"):
        raise InvalidInputError(f"usage.availability invalid: {availability!r}")

    if availability == "unavailable":
        if value is not None:
            raise InvalidInputError("usage with availability='unavailable' must have value=None (null)")
        if not isinstance(reason, str) or not reason.strip():
            raise InvalidInputError("usage with availability='unavailable' requires non-empty reason")
    else:
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise InvalidInputError(f"usage.value must be non-negative int when availability={availability!r}")

    for tok_name, tok_val in (("input_tokens", in_tok), ("output_tokens", out_tok)):
        if tok_val is not None and (not isinstance(tok_val, int) or isinstance(tok_val, bool) or tok_val < 0):
            raise InvalidInputError(f"usage.{tok_name} must be non-negative int or None")

    return UsageRecord(
        attempt_id=str(attempt_id),
        dimension=str(dimension),
        availability=str(availability),
        value=value,
        unit=str(unit),
        source=str(source),
        reason=str(reason) if reason is not None else None,
        schema_version=sv,
        input_tokens=in_tok,
        output_tokens=out_tok,
    )


def store_usage(conn: sqlite3.Connection, run_id: str, record: UsageRecord, recorded_at: str) -> None:
    conn.execute(
        """
        INSERT INTO usage_records (
            attempt_id, run_id, dimension, availability, value,
            input_tokens, output_tokens, unit, source, reason, schema_version, recorded_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(attempt_id, dimension) DO UPDATE SET
            availability = excluded.availability,
            value = excluded.value,
            input_tokens = excluded.input_tokens,
            output_tokens = excluded.output_tokens,
            reason = excluded.reason,
            recorded_at = excluded.recorded_at
        """,
        record.to_storage_tuple(run_id, recorded_at),
    )


