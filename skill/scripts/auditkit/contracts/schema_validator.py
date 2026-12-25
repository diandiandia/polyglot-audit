"""Minimal stdlib Draft 2020-12 JSON Schema subset validator, loader, and x-* stripper.

Aligned with SOFTWARE_DESIGN_V2_1.md §4.2 and SWR21-002:
- `load_schema(name)` loads one of the 8 authoritative schemas and allows read-only `x-*` keys.
- Non-`x-*` unknown keywords fail immediately with `SchemaLoadError`.
- `strip_x_keys(schema)` deterministically removes all `x-*` annotation keys prior to host dispatch.
- `validate(instance, schema)` returns structured `list[Violation]`.
"""

from __future__ import annotations

import copy
import datetime
import hashlib
import json
import math
import os
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from auditkit.contracts.errors import SchemaLoadError, ValidationRejected
from auditkit.contracts.types import Violation

SUPPORTED_KEYWORDS: Set[str] = {
    "$schema",
    "$id",
    "$defs",
    "$ref",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "enum",
    "const",
    "oneOf",
    "pattern",
    "title",
    "description",
}

AUTHORITATIVE_SCHEMA_NAMES: Tuple[str, ...] = (
    "run_config",
    "run_state",
    "snapshot_manifest",
    "unit",
    "task_spec",
    "worker_result",
    "finding",
    "dossier_export",
)

DEFAULT_SCHEMAS_DIR: Path = Path(__file__).resolve().parents[3] / "schemas"


def is_extension_keyword(key: str) -> bool:
    """Return True if a JSON Schema key is an allowed `x-*` extension annotation."""
    return isinstance(key, str) and key.startswith("x-")


def canonical_json_sha256(payload: Any) -> str:
    """Compute canonical deterministic UTF-8 SHA-256 over a JSON-serializable object."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def strip_x_keys(schema: Any) -> Any:
    """Pure function deterministically stripping all `x-*` annotation keys from a JSON schema."""
    return _strip_schema_node(schema)


def _strip_schema_node(node: Any) -> Any:
    if isinstance(node, list):
        return [_strip_schema_node(item) for item in node]
    if not isinstance(node, dict):
        return copy.deepcopy(node)

    cleaned: Dict[str, Any] = {}
    for key, val in node.items():
        if is_extension_keyword(key):
            continue
        if key in ("properties", "$defs") and isinstance(val, dict):
            # Keys inside properties/$defs are field/definition identifiers, values are subschemas.
            cleaned[key] = {prop_name: _strip_schema_node(prop_schema) for prop_name, prop_schema in val.items()}
        elif key in ("enum", "const"):
            cleaned[key] = copy.deepcopy(val)
        elif key == "oneOf" and isinstance(val, list):
            cleaned[key] = [_strip_schema_node(branch) for branch in val]
        elif key in ("items", "additionalProperties"):
            cleaned[key] = _strip_schema_node(val) if isinstance(val, dict) else copy.deepcopy(val)
        else:
            cleaned[key] = copy.deepcopy(val)
    return cleaned


def collect_x_untrusted_derived_paths(schema: Dict[str, Any]) -> List[str]:
    """Discover all property paths annotated with `x-untrusted-derived: true` in a schema."""
    discovered: List[str] = []

    def _walk(node: Any, path_prefix: str, visited_refs: Tuple[str, ...]) -> None:
        if not isinstance(node, dict):
            return
        if "$ref" in node and isinstance(node["$ref"], str):
            ref = node["$ref"]
            if ref in visited_refs:
                return
            resolved = _resolve_pointer(schema, ref)
            if isinstance(resolved, dict):
                _walk(resolved, path_prefix, visited_refs + (ref,))
            return
        if node.get("x-untrusted-derived") is True and path_prefix:
            discovered.append(path_prefix)
        props = node.get("properties")
        if isinstance(props, dict):
            for prop_name, prop_schema in props.items():
                next_prefix = f"{path_prefix}.{prop_name}" if path_prefix else prop_name
                _walk(prop_schema, next_prefix, visited_refs)
        items = node.get("items")
        if isinstance(items, dict):
            arr_prefix = f"{path_prefix}[]" if path_prefix else "[]"
            if items.get("x-untrusted-derived") is True:
                discovered.append(arr_prefix)
            _walk(items, arr_prefix, visited_refs)
        one_of = node.get("oneOf")
        if isinstance(one_of, list):
            for branch in one_of:
                _walk(branch, path_prefix, visited_refs)
        add_props = node.get("additionalProperties")
        if isinstance(add_props, dict):
            _walk(add_props, f"{path_prefix}.*" if path_prefix else "*", visited_refs)

    _walk(schema, "", ())
    return sorted(set(discovered))


def _resolve_pointer(root_schema: Dict[str, Any], ref: str) -> Any:
    if not isinstance(ref, str) or not ref.startswith("#/"):
        raise SchemaLoadError(f"Unsupported or external JSON pointer '$ref': {ref!r}")
    parts = ref[2:].split("/")
    curr: Any = root_schema
    for part in parts:
        token = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(curr, dict) or token not in curr:
            raise SchemaLoadError(f"Unresolvable JSON pointer '$ref': {ref!r}")
        curr = curr[token]
    return curr


def validate_schema_syntax(schema: Any, path: str = "#", root_schema: Optional[Dict[str, Any]] = None) -> None:
    """Validate that a JSON Schema stays strictly within the supported Draft 2020-12 subset plus `x-*`."""
    if not isinstance(schema, dict):
        raise SchemaLoadError(f"Schema at '{path}' must be an object, got {type(schema).__name__}")
    root = schema if root_schema is None else root_schema

    for key, val in schema.items():
        if is_extension_keyword(key):
            continue
        if key not in SUPPORTED_KEYWORDS:
            raise SchemaLoadError(
                f"Unsupported non-extension schema keyword '{key}' at '{path}'",
                details={"keyword": key, "path": path},
            )

        if key == "$ref":
            _resolve_pointer(root, val)
        elif key == "pattern":
            if not isinstance(val, str):
                raise SchemaLoadError(f"'pattern' at '{path}' must be a string")
            try:
                re.compile(val)
            except re.error as exc:
                raise SchemaLoadError(f"Invalid regex pattern at '{path}': {exc}") from exc
        elif key in ("properties", "$defs"):
            if not isinstance(val, dict):
                raise SchemaLoadError(f"'{key}' at '{path}' must be an object")
            for sub_name, sub_schema in val.items():
                validate_schema_syntax(sub_schema, f"{path}/{key}/{sub_name}", root)
        elif key == "items":
            validate_schema_syntax(val, f"{path}/items", root)
        elif key == "additionalProperties":
            if isinstance(val, bool):
                if val is True:
                    raise SchemaLoadError(
                        f"'additionalProperties: true' is unsupported at '{path}'; use false or a schema object"
                    )
            elif isinstance(val, dict):
                validate_schema_syntax(val, f"{path}/additionalProperties", root)
            else:
                raise SchemaLoadError(f"Invalid 'additionalProperties' value at '{path}'")
        elif key == "oneOf":
            if not isinstance(val, list) or not val:
                raise SchemaLoadError(f"'oneOf' at '{path}' must be a non-empty array")
            for idx, branch in enumerate(val):
                validate_schema_syntax(branch, f"{path}/oneOf/{idx}", root)
        elif key == "required":
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                raise SchemaLoadError(f"'required' at '{path}' must be an array of strings")


def load_schema(name: str, schemas_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Load and syntax-check one of the 8 authoritative JSON Schemas (allowing read-only `x-*`)."""
    base_dir = Path(schemas_dir) if schemas_dir is not None else DEFAULT_SCHEMAS_DIR
    clean = name.strip()
    if clean.endswith(".schema.json"):
        short_name = clean[: -len(".schema.json")]
        file_name = clean
    else:
        short_name = clean
        file_name = f"{clean}.schema.json"

    if "/" in short_name or "\\" in short_name or ".." in short_name:
        raise SchemaLoadError(f"Invalid schema name '{name}'")
    if short_name not in AUTHORITATIVE_SCHEMA_NAMES and schemas_dir is None:
        raise SchemaLoadError(
            f"Unknown schema '{name}'; must be one of {list(AUTHORITATIVE_SCHEMA_NAMES)}",
            details={"schema_name": name},
        )

    target = base_dir / file_name
    if not target.is_file():
        raise SchemaLoadError(f"Schema file not found: {target}", details={"path": str(target)})
    try:
        loaded = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SchemaLoadError(f"Failed to load JSON schema '{target}': {exc}") from exc

    validate_schema_syntax(loaded)
    return loaded


class SchemaValidator:
    """Minimal pure-stdlib JSON Schema validator returning structured `list[Violation]`."""

    def __init__(self, schema: Dict[str, Any]) -> None:
        validate_schema_syntax(schema)
        self.schema = schema

    def _resolve_ref(self, ref: str) -> Dict[str, Any]:
        target = _resolve_pointer(self.schema, ref)
        if not isinstance(target, dict):
            raise SchemaLoadError(f"Resolved '$ref' {ref!r} is not a schema object")
        return target

    @staticmethod
    def _matches_type(instance: Any, expected: str) -> bool:
        if expected == "object":
            return isinstance(instance, dict)
        if expected == "array":
            return isinstance(instance, list)
        if expected == "string":
            return isinstance(instance, str)
        if expected == "boolean":
            return isinstance(instance, bool)
        if expected == "integer":
            return isinstance(instance, int) and not isinstance(instance, bool)
        if expected == "number":
            return (
                isinstance(instance, (int, float))
                and not isinstance(instance, bool)
                and math.isfinite(float(instance))
            )
        if expected == "null":
            return instance is None
        return False

    @classmethod
    def _json_equal(cls, a: Any, b: Any) -> bool:
        """JSON equality where booleans never equal integers/floats (e.g. True != 1)."""
        if isinstance(a, bool) or isinstance(b, bool):
            return isinstance(a, bool) and isinstance(b, bool) and a is b
        if isinstance(a, (int, float)) and isinstance(b, (int, float)):
            return a == b
        if type(a) is not type(b):
            return False
        if isinstance(a, list):
            return len(a) == len(b) and all(cls._json_equal(x, y) for x, y in zip(a, b))
        if isinstance(a, dict):
            return set(a.keys()) == set(b.keys()) and all(cls._json_equal(a[k], b[k]) for k in a)
        return a == b

    def validate(self, instance: Any) -> List[Violation]:
        """Validate `instance` against this validator's schema and return all violations."""
        violations: List[Violation] = []
        self._validate_node(instance, self.schema, "$", violations)
        return violations

    def validate_or_raise(self, instance: Any, validation_path: Optional[Path] = None) -> None:
        """Validate `instance`, raising `ValidationRejected` when violations exist."""
        violations = self.validate(instance)
        if violations:
            if validation_path is not None:
                write_validation_log(
                    validation_path,
                    task_id=str(instance.get("task_id", "")) if isinstance(instance, dict) else "",
                    attempt_id=str(instance.get("attempt_id", "")) if isinstance(instance, dict) else "",
                    raw_payload=instance,
                    violations=violations,
                )
            raise ValidationRejected(
                f"Schema validation rejected with {len(violations)} violation(s)",
                violations=violations,
                validation_path=str(validation_path) if validation_path else None,
            )

    def _validate_node(
        self,
        instance: Any,
        schema: Dict[str, Any],
        path: str,
        violations: List[Violation],
    ) -> None:
        if "$ref" in schema:
            target = self._resolve_ref(schema["$ref"])
            merged = {k: v for k, v in schema.items() if k != "$ref"}
            self._validate_node(instance, target, path, violations)
            if merged:
                self._validate_node(instance, merged, path, violations)
            return

        if "oneOf" in schema:
            branch_matches = 0
            branch_errors: List[List[Violation]] = []
            for branch in schema["oneOf"]:
                sub_v: List[Violation] = []
                self._validate_node(instance, branch, path, sub_v)
                if not sub_v:
                    branch_matches += 1
                else:
                    branch_errors.append(sub_v)
            if branch_matches == 0:
                sample = "; ".join(str(v) for v in (branch_errors[0][:2] if branch_errors else []))
                violations.append(
                    Violation(path=path, message=f"does not match any allowed oneOf schema ({sample})", rule_id="oneOf")
                )
            elif branch_matches > 1:
                violations.append(
                    Violation(
                        path=path,
                        message=f"matched {branch_matches} oneOf branches; must match exactly one",
                        rule_id="oneOf",
                    )
                )

        if isinstance(instance, float) and not math.isfinite(instance):
            violations.append(
                Violation(
                    path=path,
                    message=f"non-finite numeric value {instance!r} (NaN and Infinity are not allowed in JSON)",
                    rule_id="type",
                )
            )
            return

        if "type" in schema:
            expected_type = schema["type"]
            if isinstance(expected_type, str) and not self._matches_type(instance, expected_type):
                violations.append(
                    Violation(
                        path=path,
                        message=f"expected type '{expected_type}', got '{type(instance).__name__}'",
                        rule_id="type",
                    )
                )
                return

        if "const" in schema and not self._json_equal(instance, schema["const"]):
            violations.append(
                Violation(path=path, message=f"must equal const {schema['const']!r}", rule_id="const")
            )

        if "enum" in schema and not any(self._json_equal(instance, cand) for cand in schema["enum"]):
            violations.append(
                Violation(path=path, message=f"value {instance!r} is not in enum {schema['enum']!r}", rule_id="enum")
            )

        if isinstance(instance, str):
            min_len = schema.get("minLength")
            max_len = schema.get("maxLength")
            pattern = schema.get("pattern")
            if min_len is not None and len(instance) < min_len:
                violations.append(
                    Violation(path=path, message=f"length {len(instance)} < minLength {min_len}", rule_id="minLength")
                )
            if max_len is not None and len(instance) > max_len:
                violations.append(
                    Violation(path=path, message=f"length {len(instance)} > maxLength {max_len}", rule_id="maxLength")
                )
            if pattern is not None:
                # Reject trailing newline bypass on `$`-anchored regexes (JSON Schema ECMA-262 semantics).
                if re.search(pattern, instance) is None or (
                    pattern.endswith("$") and not pattern.endswith(r"\$") and instance.endswith("\n")
                ):
                    violations.append(
                        Violation(path=path, message=f"does not match pattern {pattern!r}", rule_id="pattern")
                    )

        if isinstance(instance, (int, float)) and not isinstance(instance, bool):
            minimum = schema.get("minimum")
            maximum = schema.get("maximum")
            if minimum is not None and instance < minimum:
                violations.append(
                    Violation(path=path, message=f"value {instance} < minimum {minimum}", rule_id="minimum")
                )
            if maximum is not None and instance > maximum:
                violations.append(
                    Violation(path=path, message=f"value {instance} > maximum {maximum}", rule_id="maximum")
                )

        if isinstance(instance, list):
            min_items = schema.get("minItems")
            max_items = schema.get("maxItems")
            if min_items is not None and len(instance) < min_items:
                violations.append(
                    Violation(path=path, message=f"array has {len(instance)} items < minItems {min_items}", rule_id="minItems")
                )
            if max_items is not None and len(instance) > max_items:
                violations.append(
                    Violation(path=path, message=f"array has {len(instance)} items > maxItems {max_items}", rule_id="maxItems")
                )
            if schema.get("uniqueItems"):
                seen = set()
                for idx, item in enumerate(instance):
                    key = json.dumps(item, sort_keys=True) if isinstance(item, (dict, list)) else repr(item)
                    if key in seen:
                        violations.append(
                            Violation(path=f"{path}[{idx}]", message="duplicate item violates uniqueItems", rule_id="uniqueItems")
                        )
                        break
                    seen.add(key)
            item_schema = schema.get("items")
            if isinstance(item_schema, dict):
                for idx, item in enumerate(instance):
                    self._validate_node(item, item_schema, f"{path}[{idx}]", violations)

        if isinstance(instance, dict):
            req_fields = schema.get("required") or []
            for req in req_fields:
                if req not in instance:
                    violations.append(
                        Violation(path=f"{path}.{req}", message=f"missing required property '{req}'", rule_id="required")
                    )
            props = schema.get("properties") or {}
            for prop_name, prop_val in instance.items():
                prop_path = f"{path}.{prop_name}"
                if prop_name in props:
                    self._validate_node(prop_val, props[prop_name], prop_path, violations)
                elif "additionalProperties" in schema:
                    add_prop = schema["additionalProperties"]
                    if add_prop is False:
                        violations.append(
                            Violation(
                                path=prop_path,
                                message=f"unexpected additional property '{prop_name}'",
                                rule_id="additionalProperties",
                            )
                        )
                    elif isinstance(add_prop, dict):
                        self._validate_node(prop_val, add_prop, prop_path, violations)


def validate(instance: Any, schema: Dict[str, Any]) -> List[Violation]:
    """Validate `instance` against `schema` and return structured `list[Violation]`."""
    return SchemaValidator(schema).validate(instance)


def write_validation_log(
    validation_path: Path,
    *,
    task_id: str,
    attempt_id: str,
    raw_payload: Any,
    violations: List[Any],
    extra: Optional[Dict[str, Any]] = None,
) -> Path:
    """Persist rejected raw payload and violations list to `tasks/<id>/validation.json`.

    ``violations`` accepts `Violation` objects or their serialized dicts; ``extra``
    adds bookkeeping fields (e.g. the per-attempt repair-round counter).
    """
    validation_path.parent.mkdir(parents=True, exist_ok=True)
    log_obj = {
        "task_id": task_id or "unknown",
        "attempt_id": attempt_id or "unknown",
        "raw_hash": canonical_json_sha256(raw_payload),
        "violations": [v.to_dict() if hasattr(v, "to_dict") else dict(v) for v in violations],
        "raw_payload": raw_payload,
        "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    if extra:
        log_obj.update(extra)
    wr_schema = load_schema("worker_result")
    vlog_subschema = (wr_schema.get("$defs") or {}).get("validation_log")
    if isinstance(vlog_subschema, dict):
        vlog_violations = validate(log_obj, vlog_subschema)
        if vlog_violations:
            raise ValidationRejected(
                f"validation_log payload violates worker_result.$defs.validation_log: {vlog_violations[0]}",
                violations=vlog_violations,
            )
    tmp_path = validation_path.with_name(f".{validation_path.name}.tmp-{os.getpid()}")
    tmp_path.write_text(json.dumps(log_obj, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp_path, validation_path)
    return validation_path


def validate_or_reject(
    instance: Any,
    schema: Dict[str, Any],
    *,
    semantic_fn: Optional[Callable[[Any, Optional[Dict[str, Any]]], List[Violation]]] = None,
    semantic_ctx: Optional[Dict[str, Any]] = None,
    validation_path: Optional[Path] = None,
    task_id: str = "",
    attempt_id: str = "",
) -> None:
    """Run schema + optional semantic validation, logging `validation.json` before raising `ValidationRejected`."""
    violations = validate(instance, schema)
    if not violations and semantic_fn is not None:
        violations.extend(semantic_fn(instance, semantic_ctx))
    if violations:
        if validation_path is not None:
            resolved_task_id = task_id or (str(instance.get("task_id", "")) if isinstance(instance, dict) else "")
            resolved_attempt_id = attempt_id or (str(instance.get("attempt_id", "")) if isinstance(instance, dict) else "")
            write_validation_log(
                validation_path,
                task_id=resolved_task_id or "unknown",
                attempt_id=resolved_attempt_id or "unknown",
                raw_payload=instance,
                violations=violations,
            )
        raise ValidationRejected(
            f"Validation rejected with {len(violations)} violation(s)",
            violations=violations,
            validation_path=str(validation_path) if validation_path else None,
        )
