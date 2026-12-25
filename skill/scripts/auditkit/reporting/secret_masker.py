"""Secret and credential masking in audit reports and logs.

Implements DSR-069 / SD-08 / SR-010:
- Detects API keys, tokens, passwords, private keys, and claim tokens.
- Replaces raw secret bytes with redaction placeholders.
- Preserves file paths and line anchors while masking credential contents.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md §2
# 设计依据: docs/design/SOFTWARE_DESIGN_V2_1.md §4.9
# SWR21-023 / SDR21-037:
#   - SecretMasker.sanitize_layer_b1: 层 B1 仅遮蔽秘密字面值，保留文件相对路径与结构
#   - SecretMasker.sanitize_layer_b2: 层 B2 portable.json 高基数/复合私有词元边界过滤
#     + 保留安全词白名单 (auth/token/sql/upload 等) + 路径/URL/Email/Hash 遮蔽 + 禁自由文本
#

from __future__ import annotations
import csv
import io
import json
import re
from typing import Any, Dict, FrozenSet, List, Optional, Tuple


SECRET_PATTERNS = [
    # API keys / Bearer tokens / JWTs / vendor tokens / claim tokens
    (re.compile(r"(?i)(bearer\s+[a-zA-Z0-9_\-\.]{16,})"), "[REDACTED_BEARER_TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{6,})?"), "[REDACTED_JWT]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)(api[_-]?key\s*[:=]\s*['\"]?)[a-zA-Z0-9_\-\.]{12,}(['\"]?)"), r"\1[REDACTED_API_KEY]\2"),
    (re.compile(r"(?i)(secret[_-]?key\s*[:=]\s*['\"]?)[a-zA-Z0-9_\-\.]{12,}(['\"]?)"), r"\1[REDACTED_SECRET]\2"),
    # The value class must stop at structural brackets (``{`` ``}`` ``[`` ``]``
    # ``)``) and the JSON-escape backslash: a greedy class swallows them as part
    # of the value, corrupting surrounding shell/JSON syntax (`${VAR:<secret>}`
    # loses its brace), and a second masking pass over serialized JSON ate the
    # escape backslash of ``VAR:[REDACTED_PASSWORD]\\\"`` — invalid-JSON-ing the
    # staged report (G4-3 live-run discovery, 2026-12-05). Excluding ``[`` also
    # stops the masked ``[REDACTED_PASSWORD]`` token itself from re-matching and
    # appending one bracket per pass.
    (re.compile(r"(?i)(password\s*[:=]\s*['\"]?)[^'\"\s,;}{)\[\]\\]{4,}(['\"]?)"), r"\1[REDACTED_PASSWORD]\2"),
    (re.compile(r"(?i)(claim_token\s*[:=]\s*['\"]?)[a-zA-Z0-9_\-]{16,}(['\"]?)"), r"\1[REDACTED_TOKEN]\2"),
    (re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]+?-----END [A-Z ]+ PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
]


def mask_secrets(text: str) -> str:
    """Mask known credential literal patterns while preserving file paths and syntax."""
    if not text:
        return text

    sanitized = text
    for regex, repl in SECRET_PATTERNS:
        sanitized = regex.sub(repl, sanitized)
    return sanitized


def mask_tree(obj: Any) -> Any:
    """Recursively mask every string value inside a JSON-serializable structure."""
    if isinstance(obj, str):
        return mask_secrets(obj)
    if isinstance(obj, dict):
        return {k: mask_tree(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_tree(v) for v in obj]
    if isinstance(obj, tuple):
        return [mask_tree(v) for v in obj]
    return obj


def mask_json_text(json_text: str) -> str:
    """Parse a JSON document, mask all string values, and re-serialize."""
    if not json_text:
        return json_text
    try:
        parsed = json.loads(json_text)
    except (ValueError, TypeError):
        return mask_secrets(json_text)
    return json.dumps(mask_tree(parsed), indent=2, ensure_ascii=False)


def mask_csv_text(csv_text: str) -> str:
    """Mask every cell of a CSV document (DSR-069 / SWR-010)."""
    if not csv_text:
        return csv_text

    output = io.StringIO()
    writer = csv.writer(output)
    for row in csv.reader(io.StringIO(csv_text)):
        writer.writerow([mask_secrets(cell) for cell in row])
    return output.getvalue()


class SecretMasker:
    """Dual-layer secret and identity sanitization helper (SWR21-023 / SD §4.9)."""

    SECURITY_ALLOWLIST: FrozenSet[str] = frozenset({
        "auth", "authentication", "authorization", "token", "sql", "sqli", "upload",
        "uploads", "csrf", "xss", "ssrf", "xxe", "rce", "idor", "deserialization",
        "path_traversal", "crypto", "password", "secret", "session", "cookie", "jwt",
        "oauth", "acl", "rbac", "guard", "sanitizer", "signature", "cert", "tls",
        # Terminal states, fidelities, verdicts, severity/urgency & anomaly categories
        "complete", "incomplete", "paused", "finalizing", "adjudicating", "active",
        "ready", "salvaged_from_corrupt", "ast_exact", "tool_assisted", "heuristic_regex",
        "confirmed", "needs_validation", "rejected", "unverified",
        "e1", "e2", "e3", "p0", "p1", "p2", "p3", "v1", "v2", "v3",
        "critical", "high", "medium", "low", "info",
        "flow", "coverage", "cost", "verification", "knowledge", "adaptation",
        "error", "usage_missing", "unknown", "none", "true", "false", "exact",
        "unavailable", "computed", "enforced", "mitigated", "portable",
        "c", "cpp", "csharp", "go", "java", "rust", "python", "javascript",
        "typescript", "kotlin", "scala", "php", "ruby", "swift", "shell", "objective-c", "en", "zh",
        "snapshot_drift", "coverage_gap", "budget_exhausted", "packet_overflow",
    })

    _URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
    _EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
    _UNIX_OR_WIN_PATH_RE = re.compile(
        r"(?:[A-Za-z]:\\[^\s'\"]+|(?:^|[\s'\"(])(?:\.{0,2}/)?(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]+)"
    )
    _HEX_HASH_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")
    _CAMEL_PRIVATE_RE = re.compile(r"\b[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+\b")
    _COMPOUND_PRIVATE_RE = re.compile(r"\b[A-Za-z]+(?:[-_][A-Za-z0-9]+){2,}\b")
    _ID_LIKE_VALUE_RE = re.compile(r"^(?:run|gen|snp|art|ht|vt|cand|f)-[A-Za-z0-9_-]{4,}$", re.IGNORECASE)
    # `reason` carries program-generated diagnostic constants (telemetry-missing
    # causes), not target-derived free text; keep it (capped at 64 chars) so the
    # null-with-reason policy (SWR21-024) survives Layer B2 sanitization.
    # `run_id_digest` is the one-way SHA-256 of the run id — already pseudonymous,
    # and required verbatim (64 hex) by the portable_review contract.
    # `rule_id` is a fixed program-side alert rule name (closed enum), not a
    # target-derived compound identifier.
    # `reason` is checked separately in sanitize_layer_b2/check_layer_b2_clean:
    # diagnostic telemetry reasons (<=64 chars) are exempt from 5-word prose
    # redaction, while still checked for secrets, URLs, emails, paths, and
    # forbidden target identifiers.
    _SAFE_SCALAR_KEYS = frozenset(
        {"run_id", "generation_id", "schema_version", "run_id_digest", "rule_id"}
    )

    def sanitize_layer_b1(self, payload: Any) -> Any:
        """Layer B1 sanitization: mask raw secret literals ONLY while preserving paths and schema."""
        if isinstance(payload, str):
            return mask_secrets(payload)
        if isinstance(payload, dict):
            return {k: self.sanitize_layer_b1(v) for k, v in payload.items()}
        if isinstance(payload, list):
            return [self.sanitize_layer_b1(v) for v in payload]
        if isinstance(payload, tuple):
            return [self.sanitize_layer_b1(v) for v in payload]
        return payload

    @classmethod
    def _filter_private_tokens(cls, text: str) -> str:
        """Mask paths/URLs/emails/hashes and compound private identifiers with word-boundary filtering,
        preserving security-analysis terms in SECURITY_ALLOWLIST.
        """
        s = mask_secrets(text)
        s = cls._URL_RE.sub("[MASKED_URL]", s)
        s = cls._EMAIL_RE.sub("[MASKED_EMAIL]", s)
        s = cls._UNIX_OR_WIN_PATH_RE.sub(lambda m: " [MASKED_PATH]" if m.group(0).startswith(" ") else "[MASKED_PATH]", s)
        s = cls._HEX_HASH_RE.sub("[MASKED_HASH]", s)

        def _repl_word(m: re.Match[str]) -> str:
            tok = m.group(0)
            if tok.lower() in cls.SECURITY_ALLOWLIST:
                return tok
            if cls._ID_LIKE_VALUE_RE.match(tok):
                return tok
            return "[MASKED_IDENT]"

        s = cls._CAMEL_PRIVATE_RE.sub(_repl_word, s)
        s = cls._COMPOUND_PRIVATE_RE.sub(_repl_word, s)
        return s

    def sanitize_layer_b2(
        self,
        payload: Any,
        *,
        forbidden_identifiers: Optional[Tuple[str, ...] | List[str]] = None,
        lock_export: bool = True,
    ) -> Dict[str, Any]:
        """Layer B2 sanitization for ``portable.json`` (SWR21-023 / SD §4.9):
        - Rejects/strips free-text prose strings (>64 chars or multi-word narrative sentences).
        - Applies word-boundary filtering for high-cardinality / compound private tokens
          while preserving security-analysis keywords (auth/token/sql/upload/...).
        - Masks file paths, URLs, emails, long hex hashes, and secret literals.
        - Enforces ``export_locked=True`` by default unless caller specifies opt-out.
        """
        extra_forbidden = tuple(str(x).lower() for x in (forbidden_identifiers or ()) if x)

        def _walk(node: Any, key_name: str = "") -> Any:
            if node is None or isinstance(node, (bool, int, float)):
                return node
            if isinstance(node, str):
                if key_name in self._SAFE_SCALAR_KEYS:
                    return mask_secrets(node)[:64]
                low = node.lower()
                if any(re.search(rf"(?<![A-Za-z0-9_]){re.escape(term)}(?![A-Za-z0-9_])", low) for term in extra_forbidden):
                    return "[REDACTED_TARGET_IDENT]"
                if key_name == "reason":
                    cleaned_reason = mask_secrets(node)
                    cleaned_reason = self._URL_RE.sub("[MASKED_URL]", cleaned_reason)
                    cleaned_reason = self._EMAIL_RE.sub("[MASKED_EMAIL]", cleaned_reason)
                    cleaned_reason = self._UNIX_OR_WIN_PATH_RE.sub(
                        lambda m: " [MASKED_PATH]" if m.group(0).startswith(" ") else "[MASKED_PATH]",
                        cleaned_reason,
                    )
                    cleaned_reason = self._HEX_HASH_RE.sub("[MASKED_HASH]", cleaned_reason)
                    return cleaned_reason[:64]
                cleaned = self._filter_private_tokens(node)
                # Forbid long free-text prose in Layer B2 portable payload
                if len(cleaned) > 64 or (len(cleaned.split()) >= 5 and "[" not in cleaned):
                    return "[REDACTED_FREE_TEXT]"
                return cleaned
            if isinstance(node, dict):
                return {k: _walk(v, str(k)) for k, v in node.items()}
            if isinstance(node, (list, tuple)):
                return [_walk(v, key_name) for v in node]
            return str(node)[:64]

        if not isinstance(payload, dict):
            return {"export_locked": bool(lock_export), "data": _walk(payload)}

        out = _walk(payload)
        if lock_export:
            out["export_locked"] = True
        return out

    @classmethod
    def check_layer_b2_clean(
        cls,
        portable_doc: Dict[str, Any],
        forbidden_identifiers: Optional[List[str]] = None,
        *,
        require_export_locked: bool = False,
    ) -> Tuple[bool, List[str]]:
        """Validate Layer B2 portable doc contains zero leaked secrets/target terms/paths/URLs/free text."""
        errors: List[str] = []
        if require_export_locked and (not isinstance(portable_doc, dict) or portable_doc.get("export_locked") is not True):
            errors.append("Layer B2 violation: export_locked must be True")
        serialized = json.dumps(portable_doc, ensure_ascii=False)
        for regex, _repl in SECRET_PATTERNS:
            if regex.search(serialized):
                errors.append("Layer B2 violation: secret literal leaked")
                break
        if cls._URL_RE.search(serialized):
            errors.append("Layer B2 violation: URL leaked")
        if cls._EMAIL_RE.search(serialized):
            errors.append("Layer B2 violation: email leaked")
        for term in forbidden_identifiers or []:
            if term and re.search(rf"(?<![A-Za-z0-9_]){re.escape(term)}(?![A-Za-z0-9_])", serialized, re.IGNORECASE):
                errors.append(f"Layer B2 violation: private identifier '{term}' leaked")

        def _walk_values(node: Any, key_name: str = "") -> None:
            if isinstance(node, str):
                if len(node) > 64:
                    errors.append(f"Layer B2 violation: free text exceeds 64 chars at '{key_name}'")
                    return
                if key_name not in cls._SAFE_SCALAR_KEYS:
                    cleaned_for_path = node.replace("[MASKED_PATH]", "")
                    if cls._UNIX_OR_WIN_PATH_RE.search(cleaned_for_path):
                        errors.append(f"Layer B2 violation: path leaked at '{key_name}'")
            elif isinstance(node, dict):
                for k, v in node.items():
                    _walk_values(v, str(k))
            elif isinstance(node, (list, tuple)):
                for v in node:
                    _walk_values(v, key_name)

        _walk_values(portable_doc)
        return len(errors) == 0, errors
