"""Card admission verification and governance.

Implements DSR-045 / DSR-071 / DSR-077 / SD-02 / SD-11:
- Quality verification of language cards:
  1. Unique card ID matching format.
  2. Concrete platform & language conditions.
  3. Clear security mechanism and source/sink clues.
  4. Mandatory 'not_candidate_when' section to avoid generic code smells.
  5. Synthetic vulnerable example and safe fix example.
  6. Verified public reference (CWE / language documentation).
  7. Regex signal hits on the synthetic vulnerable example.
  8. Independent review record.
- Admission gating: requires 2 independent run corroborations or blocking bug exception.
"""

# 需求追踪 (Requirement Traceability)
# ---------------------------------------------------------------------------
# 上层需求: docs/design/SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md §2
# 设计依据: docs/design/SOFTWARE_DESIGN_V2_1.md §4.8
# SWR21-022 / SDR21-033:
#   - 信号三查（正例命中 ∧ 反例零误报 ∧ 去私有测试名）
#   - 卡片六检（>=3语言特有API、文本去重、apis.json正向登记含官方文档、正反样本、安全限定节、正文英文）
#   - 泄漏关键词归零检查
#   - 零跨包反向依赖（knowledge -> {}，不导入 contracts/inventory）
# SWR-016 / SWR-028 保持向后兼容。
#

from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


class KnowledgeInputError(ValueError):
    """Local input validation error preserving DAG acyclicity (knowledge -> {})."""

    error_code = "INVALID_INPUT"

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class CardAdmissionChecker:
    """Validates language cards, signals, API registrations, and portable imports.

    Requirements: SWR21-022(三查+六检+apis.json+防泄漏), SWR-002, SWR-016, SWR-028
    """

    REQUIRED_CARD_FIELDS = [
        "id",
        "title",
        "language",
        "platform_conditions",
        "security_mechanism",
        "source_sink_clues",
        "tracking_guards",
        "not_candidate_when",
        "synthetic_vulnerable_example",
        "synthetic_safe_example",
        "public_references",
        "signals",
        "review_record",
    ]

    FORBIDDEN_TEMPLATE_SNIPPETS = (
        "Root cause lies in language semantics",
        "Not a candidate when input is a hardcoded constant",
        "External input from HTTP, CLI, file, or environment",
        "Verify whether bounds, type checks, or sanitizers are applied prior to",
        "Standard Kotlin platform runtime",
        "Security-Review-Board",
        "security.internal",
    )

    # Synthetic variable/path/test-fixture identifiers that signal regexes MUST NOT hardcode
    SYNTHETIC_OVERFIT_PATTERNS = (
        r"\buntrusted_payload\b",
        r"\buser_expression\b",
        r"\buser_command\b",
        r"\buser_cmd_input\b",
        r"\buser_file_param\b",
        r"\buser_supplied_str\b",
        r"\buser_input\b",
        r"\buser_url\b",
        r"\buser_index\b",
        r"\buser_size\b",
        r"\buser_bio\b",
        r"\buser_n\b",
        r"\bexternal_len\b",
        r"\bremote_size\b",
        r"\bremoteSize\b",
        r"\bjsonPayload\b",
        r"\brawJson\b",
        r"\buserComment\b",
        r"\buserCode\b",
        r"\buserKey\b",
        r"\buserPath\b",
        r"\buserLength\b",
        r"\buserInput\b",
        r"\buserRole\b",
        r"\bUserProfile\b",
        r"\bUserCredentials\b",
        r"\bUserServlet\b",
        r"\badminObj\b",
        r"\bModel\.UserBio\b",
        r"\bsecretToken\b",
        r"\bexpectedToken\b",
        r"\bexpected_sig\b",
        r"\broleId1\b",
        r"\broleId2\b",
        r"\bmy_obj\b",
        r"\bshortIdx\b",
        r"\bcleanup_script_unqualified\b",
        r"\binstall_package\.sh\b",
        r"\bUNQUOTED_DIR_PATH\b",
        r"\bUNCHECKED_DEST\b",
        r"/app/uploads",
        r"/base/dir",
        r"/safe/dir",
        r"/tmp/test",
        r"example\.com",
        r"\bacme[-_]",
        r"\.internal\b",
        r"\bfoobar\b",
        r"\bdummy\b",
        r"_vuln\b",
        r"_demo\b",
    )

    _API_TOKEN_RE = re.compile(
        r"(?:"
        r"\b[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*|::[A-Za-z_][A-Za-z0-9_]*)+"
        r"|\b[A-Za-z_][A-Za-z0-9_]{1,}\s*\("
        r"|\b[a-z]+[A-Z][A-Za-z0-9_]*\b"
        r"|\b[A-Z][a-z]+[A-Z][A-Za-z0-9_]*\b"
        r"|@[A-Za-z_]\w*"
        r"|#[A-Za-z_]\w*"
        r"|`[^`]{2,40}`"
        r"|'(?:!!|==|!=|as!|as\?|try!|try\?|private|readonly|#private)'"
        r"|\b(?:rm\s+-rf|declare\s+-n|sha256sum|ssh\b|curl\b|cat\b|eval\b|exec\b|spawn\b|"
        r"Future\b|Actor\b|LazyList\b|WeakMap\b|implicit\s+def|case\s+class|lazy\s+val|"
        r"struct\s+\w+|delete\s+|new\s+Function|as\s+(?:any|[A-Z]\w*))\b"
        r")"
    )
    _NON_API_STOPWORDS = frozenset({
        "if", "for", "return", "while", "else", "so", "or", "and", "in", "on", "of",
        "the", "with", "without", "state", "strict", "from", "when", "that", "this",
    })
    _SECURITY_QUALIFICATION_RE = re.compile(
        r"auth|token|signature|cert|permission|privilege|validat|sanitiz|input|"
        r"untrusted|external|security|bound|overflow|secret|password|credential|"
        r"access|admin|role|state|attacker|network|file|path|command|query|deserial|"
        r"memory|pointer|race|alloc|type|crypto|random|exec|escape|encod|sql|xml|"
        r"html|url|redirect|constant|literal|static|config|allowlist|immutable|schema|"
        r"server-side|wire|payload|method_missing",
        re.IGNORECASE,
    )
    _ALLOWED_UNICODE_CHARS = set("—–’‘“”•·…§×÷±≤≥≠→←↔⇒")

    @classmethod
    def _extract_language_apis(cls, card: Dict[str, Any]) -> List[str]:
        parts: List[str] = [
            str(card.get("security_mechanism") or ""),
            json.dumps(card.get("source_sink_clues") or "", ensure_ascii=False),
            str(card.get("tracking_guards") or ""),
            str(card.get("synthetic_vulnerable_example") or ""),
            str(card.get("synthetic_safe_example") or ""),
        ]
        if isinstance(card.get("declared_apis"), list):
            parts.extend(str(x) for x in card["declared_apis"])
        blob = " ".join(parts)
        tokens: List[str] = []
        seen = set()
        for match in cls._API_TOKEN_RE.findall(blob):
            norm = match.strip(" (`)'").lower()
            if norm and len(norm) >= 2 and norm not in cls._NON_API_STOPWORDS:
                if norm not in seen:
                    seen.add(norm)
                    tokens.append(match.strip())
        return tokens

    @staticmethod
    def _is_english_text(text: str) -> bool:
        for ch in text:
            if ord(ch) > 127 and ch not in CardAdmissionChecker._ALLOWED_UNICODE_CHARS:
                return False
        return True

    @staticmethod
    def _text_tokens(text: str) -> set[str]:
        return set(re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", text.lower()))

    def check_leak_zero(
        self,
        texts: str | Iterable[str],
        forbidden_identifiers: Optional[Sequence[str]] = None,
    ) -> Tuple[bool, List[str]]:
        """Verify zero target-project / synthetic-private keyword leaks."""
        errors: List[str] = []
        corpus = texts if isinstance(texts, str) else "\n".join(str(x) for x in texts)
        low = corpus.lower()
        for snippet in ("security.internal", ".internal/"):
            if snippet in low:
                errors.append(f"leak check failed: forbidden internal reference '{snippet}'")
        for term in forbidden_identifiers or ():
            clean = str(term or "").strip()
            if clean and clean.lower() in low:
                errors.append(f"leak check failed: forbidden target identifier '{clean}'")
        return len(errors) == 0, errors

    def validate_signal_ci(
        self,
        signal: Dict[str, Any],
        card: Optional[Dict[str, Any]] = None,
        forbidden_terms: Optional[Sequence[str]] = None,
    ) -> Tuple[bool, List[str]]:
        """Signal 3-Check CI gate (SWR21-022):
        1. Matches synthetic_vulnerable_example (line-by-line & full snippet)
        2. Zero false positives on synthetic_safe_example
        3. No synthetic/private variable names, fixed test paths, or dummy literals
        """
        errors: List[str] = []
        if not isinstance(signal, dict) or not str(signal.get("pattern") or "").strip():
            return False, ["signal entry must contain non-empty 'pattern'"]

        pat = str(signal["pattern"])
        if pat.strip() in {".*", ".+", "\\w+", "[\\s\\S]+"}:
            errors.append(f"signal '{signal.get('pattern_id') or pat}': trivially catch-all pattern forbidden")

        try:
            rx = re.compile(pat, re.IGNORECASE)
        except re.error as e:
            return False, [f"Invalid signal regex pattern '{pat}': {e}"]

        # Check 3: synthetic/private identifier overfitting
        for ov_pat in self.SYNTHETIC_OVERFIT_PATTERNS:
            if re.search(ov_pat, pat, re.IGNORECASE):
                errors.append(
                    f"signal '{signal.get('pattern_id') or pat}' failed overfit check: "
                    f"bound to synthetic/private pattern ({ov_pat})"
                )
        for term in forbidden_terms or ():
            clean = str(term or "").strip()
            if clean and clean.lower() in pat.lower():
                errors.append(
                    f"signal '{signal.get('pattern_id') or pat}' failed leak check: contains '{clean}'"
                )

        if card is not None:
            vuln_ex = str(card.get("synthetic_vulnerable_example") or "")
            safe_ex = str(card.get("synthetic_safe_example") or "")
            # Check 1: positive example hit (respecting SignalScanner line-by-line matching)
            if vuln_ex:
                vuln_lines = vuln_ex.splitlines() or [vuln_ex]
                if not any(rx.search(line) for line in vuln_lines):
                    errors.append(
                        f"signal '{signal.get('pattern_id') or pat}' did not hit synthetic_vulnerable_example"
                    )
            # Check 2: negative/safe example zero false positives
            if safe_ex:
                safe_lines = safe_ex.splitlines() or [safe_ex]
                if any(rx.search(line) for line in safe_lines) or rx.search(safe_ex):
                    errors.append(
                        f"signal '{signal.get('pattern_id') or pat}' false-positived on synthetic_safe_example"
                    )

        return len(errors) == 0, errors

    def validate_apis_registry(
        self,
        apis_registry: Sequence[Dict[str, Any]],
        cards: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> Tuple[bool, List[str]]:
        """Verify positive API registration and public HTTPS official docs (SWR21-022)."""
        errors: List[str] = []
        by_card: Dict[str, Dict[str, Any]] = {}
        for idx, entry in enumerate(apis_registry):
            if not isinstance(entry, dict):
                errors.append(f"apis.json[{idx}] must be an object")
                continue
            cid = str(entry.get("card_id") or "").strip()
            lang = str(entry.get("language") or "").strip()
            api_desc = str(entry.get("api") or "").strip()
            doc_url = str(entry.get("doc_url") or "").strip()
            if not cid or not lang or not api_desc:
                errors.append(f"apis.json[{idx}] missing card_id/language/api")
            if not doc_url.startswith("https://") or ".internal" in doc_url.lower():
                errors.append(f"apis.json[{cid or idx}] missing valid public https doc_url")
            if cid:
                by_card[cid] = entry

        if cards is not None:
            for card in cards:
                cid = str(card.get("id") or "").strip()
                if card.get("status", "active") == "deprecated":
                    continue
                if cid not in by_card:
                    errors.append(f"card '{cid}' is not positively registered in apis.json")
                else:
                    reg = by_card[cid]
                    if reg.get("language") != card.get("language"):
                        errors.append(
                            f"apis.json language mismatch for '{cid}': "
                            f"{reg.get('language')} != {card.get('language')}"
                        )
        return len(errors) == 0, errors

    def validate_card_ci(
        self,
        card: Dict[str, Any],
        apis_registry: Optional[Sequence[Dict[str, Any]]] = None,
        sibling_cards: Optional[Sequence[Dict[str, Any]]] = None,
        forbidden_terms: Optional[Sequence[str]] = None,
        require_review: bool = False,
        check_signals: bool = True,
        similarity_threshold: float = 0.72,
    ) -> Tuple[bool, List[str]]:
        """Card 6-Check + Signal 3-Check CI admission gate (SWR21-022).

        Six card checks:
          1. >= 3 language-specific APIs / syntax constructs cited.
          2. Text deduplication / anti-boilerplate similarity below threshold against siblings.
          3. Positive registration in knowledge/registry/apis.json with public https doc_url
             (and any explicitly declared/registered APIs must match apis.json).
          4. Paired non-trivial synthetic vulnerable and safe examples (>= 20 chars, distinct).
          5. Mandatory 'not_candidate_when' security qualification section (>= 40 chars).
          6. English prose only and zero target keyword leaks.
        """
        errors: List[str] = []
        ok_base, base_errs = self.validate_card(card)
        if not ok_base:
            if require_review:
                errors.extend(base_errs)
            else:
                errors.extend(e for e in base_errs if not e.startswith("review_record"))

        # Check 1: >= 3 language-specific APIs
        apis_found = self._extract_language_apis(card)
        if len(apis_found) < 3:
            errors.append(
                f"card '{card.get('id')}' must reference >= 3 language-specific APIs/constructs "
                f"(found {len(apis_found)}: {apis_found})"
            )

        # Check 2: boilerplate & sibling dedup
        mech = str(card.get("security_mechanism") or "")
        not_cand = str(card.get("not_candidate_when") or "")
        full_json = json.dumps(card, ensure_ascii=False)
        for snip in self.FORBIDDEN_TEMPLATE_SNIPPETS:
            if snip in full_json:
                errors.append(f"card '{card.get('id')}' contains forbidden template snippet: '{snip}'")

        if sibling_cards:
            mine = self._text_tokens(mech + " " + not_cand)
            if mine:
                for sib in sibling_cards:
                    if sib.get("id") == card.get("id"):
                        continue
                    theirs = self._text_tokens(
                        str(sib.get("security_mechanism") or "")
                        + " "
                        + str(sib.get("not_candidate_when") or "")
                    )
                    if theirs:
                        jaccard = len(mine & theirs) / len(mine | theirs)
                        if jaccard >= similarity_threshold:
                            errors.append(
                                f"card '{card.get('id')}' text too similar to '{sib.get('id')}' "
                                f"(Jaccard={jaccard:.2f} >= {similarity_threshold})"
                            )

        # Check 3: apis.json positive registration + optional declared_apis verification
        if apis_registry is not None:
            by_cid = {str(e.get("card_id") or ""): e for e in apis_registry if isinstance(e, dict)}
            cid = str(card.get("id") or "")
            if cid not in by_cid:
                errors.append(f"card '{cid}' is not positively registered in apis.json")
            else:
                reg = by_cid[cid]
                doc_url = str(reg.get("doc_url") or "")
                if not doc_url.startswith("https://") or ".internal" in doc_url.lower():
                    errors.append(f"apis.json entry for '{cid}' missing valid public https doc_url")
                reg_api_text = str(reg.get("api") or "").lower()
                for decl_api in card.get("declared_apis") or []:
                    if str(decl_api).strip().lower() not in reg_api_text:
                        errors.append(
                            f"card '{cid}' declares API '{decl_api}' not registered in apis.json"
                        )

        # Check 4: paired distinct synthetic examples
        vuln_ex = str(card.get("synthetic_vulnerable_example") or "")
        safe_ex = str(card.get("synthetic_safe_example") or "")
        if vuln_ex.strip() and vuln_ex.strip() == safe_ex.strip():
            errors.append("synthetic_vulnerable_example and synthetic_safe_example must differ")

        # Check 5: mandatory security-scoped not_candidate_when section
        if len(not_cand.strip()) < 40:
            errors.append("not_candidate_when must be >= 40 chars with concrete exclusion rules")
        elif not self._SECURITY_QUALIFICATION_RE.search(not_cand):
            errors.append("not_candidate_when lacks security-path/input/guard qualification")

        # Check 6: English body & leak zero
        if not self._is_english_text(full_json):
            errors.append(f"card '{card.get('id')}' must have English-only body text")
        ok_leak, leak_errs = self.check_leak_zero(full_json, forbidden_identifiers=forbidden_terms)
        if not ok_leak:
            errors.extend(leak_errs)

        # Signal 3-Check over embedded card signals
        if check_signals:
            for sig in card.get("signals") or []:
                ok_sig, sig_errs = self.validate_signal_ci(
                    sig, card=card, forbidden_terms=forbidden_terms
                )
                if not ok_sig:
                    errors.extend(sig_errs)

        return len(errors) == 0, errors

    def validate_catalog_ci(
        self,
        knowledge_root: str | Path,
        forbidden_terms: Optional[Sequence[str]] = None,
        require_review: bool = False,
    ) -> Tuple[bool, List[str]]:
        """Validate full knowledge catalog (16 languages, signals.json, apis.json)."""
        root = Path(knowledge_root)
        errors: List[str] = []
        apis_path = root / "registry" / "apis.json"
        if not apis_path.is_file():
            return False, [f"missing registry/apis.json under {root}"]
        with open(apis_path, "r", encoding="utf-8") as f:
            apis_registry = json.load(f)

        all_cards: List[Dict[str, Any]] = []
        lang_sigs: Dict[str, List[Dict[str, Any]]] = {}
        for lang_dir in sorted((root / "languages").iterdir()):
            if not lang_dir.is_dir():
                continue
            lang = lang_dir.name
            sig_file = lang_dir / "signals.json"
            if not sig_file.is_file():
                errors.append(f"missing signals.json for language '{lang}'")
            else:
                with open(sig_file, "r", encoding="utf-8") as f:
                    lang_sigs[lang] = json.load(f)
            for cf in sorted(lang_dir.glob("*.json")):
                if cf.name in ("index.json", "signals.json"):
                    continue
                with open(cf, "r", encoding="utf-8") as f:
                    all_cards.append(json.load(f))

        ok_reg, reg_errs = self.validate_apis_registry(apis_registry, cards=all_cards)
        if not ok_reg:
            errors.extend(reg_errs)

        cards_by_id = {c.get("id"): c for c in all_cards}
        for lang, sigs in lang_sigs.items():
            for sig in sigs:
                if sig.get("status", "active") == "deprecated":
                    continue
                cid = sig.get("card_id")
                card = cards_by_id.get(cid)
                if card is None:
                    errors.append(f"signal '{sig.get('pattern_id')}' references unknown card '{cid}'")
                    continue
                ok_sig, sig_errs = self.validate_signal_ci(
                    sig, card=card, forbidden_terms=forbidden_terms
                )
                if not ok_sig:
                    errors.extend(sig_errs)

        for card in all_cards:
            if card.get("status", "active") == "deprecated":
                continue
            _, card_errs = self.validate_card_ci(
                card,
                apis_registry=apis_registry,
                sibling_cards=all_cards,
                forbidden_terms=forbidden_terms,
                require_review=require_review,
                check_signals=True,
            )
            errors.extend(card_errs)

        return len(errors) == 0, errors

    def validate_card(self, card: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """Verify that a card meets positive admission criteria.

        Requirements: SWR-002(公开来源+合成正反例) / DSR-077(正向准入检查)
        """
        errors: List[str] = []

        for field in self.REQUIRED_CARD_FIELDS:
            if field not in card or not card[field]:
                errors.append(f"Missing required field: {field}")

        # Check examples
        vuln_ex = card.get("synthetic_vulnerable_example", "")
        safe_ex = card.get("synthetic_safe_example", "")
        if len(vuln_ex) < 20:
            errors.append("synthetic_vulnerable_example is too short or missing")
        if len(safe_ex) < 20:
            errors.append("synthetic_safe_example is too short or missing")

        # Check references
        refs = card.get("public_references", [])
        if not refs or not isinstance(refs, list):
            errors.append("public_references must be a non-empty list of citations")

        # Check signals match vulnerable example (and avoid safe false positives)
        signals = card.get("signals", [])
        if not signals:
            errors.append("card must define at least one regex signal")
        else:
            hit = False
            for sig in signals:
                pat = sig.get("pattern", "")
                try:
                    rx = re.compile(pat, re.IGNORECASE)
                    if vuln_ex and any(rx.search(line) for line in (vuln_ex.splitlines() or [vuln_ex])):
                        hit = True
                    if safe_ex and (
                        any(rx.search(line) for line in (safe_ex.splitlines() or [safe_ex]))
                        or rx.search(safe_ex)
                    ):
                        errors.append(
                            f"Signal '{pat}' false-positived on synthetic_safe_example"
                        )
                except re.error as e:
                    errors.append(f"Invalid signal regex pattern '{pat}': {e}")
            if not hit and vuln_ex:
                errors.append("Defined signals did not hit on the synthetic_vulnerable_example")

        # Check review record
        rev = card.get("review_record", {})
        if not rev.get("reviewer") or not rev.get("reviewed_at"):
            errors.append("review_record must have reviewer and reviewed_at")

        return len(errors) == 0, errors

    def check_upgrade_admission(
        self,
        independent_run_ids: List[str],
        is_blocking_exception: bool = False,
        blocking_rationale: str = "",
    ) -> Tuple[bool, str]:
        """Verify admission for a skill knowledge upgrade.

        Requirements: SWR-028(两次独立运行或例外) / DSR-045(独立运行计数,例外须留理由)
        """
        if is_blocking_exception:
            if not blocking_rationale:
                return False, "Blocking bug exception requires explicit rationale"
            return True, f"Admitted via blocking exception: {blocking_rationale}"

        if len(set(independent_run_ids)) >= 2:
            return True, f"Admitted via {len(set(independent_run_ids))} independent run corroborations"

        return False, f"Admission requires at least 2 independent runs; found {len(set(independent_run_ids))}"

    # ------------------------------------------------------------------
    # DSR-071 / SR-016: 受控导入 (controlled import of portable review data)
    # ------------------------------------------------------------------
    # 与 reporting.generator 的导出白名单保持同步（同 artifacts.py 与 ledger/db.py
    # 列结构的同步约定）；本类是导入侧的准入权威，不允许自由文本进入。
    # V2.1 schema (dossier_export.schema.json #/$defs/portable_review)
    PORTABLE_REVIEW_ALLOWED_ROOT_KEYS = frozenset(
        {
            "schema_version",
            "export_kind",
            "run_id_digest",
            "skill_version",
            "knowledge_version",
            "report_generation_id",
            "revision",
            "salvaged_from_corrupt",
            "export_locked",
            "languages",
            "metrics",
            "findings_summary",
            "coverage",
            "injection_alerts",
        }
    )
    # language_stat item keys (dossier_export.schema.json #/$defs/language_stat)
    PORTABLE_REVIEW_LANGUAGE_STAT_KEYS = frozenset(
        {
            "language",
            "fidelity",
            "unit_count",
            "candidate_count",
            "confirmed_count",
        }
    )
    PORTABLE_REVIEW_LANGUAGE_STAT_FIDELITIES = frozenset({"ast_exact", "tool_assisted", "heuristic_regex"})
    PORTABLE_REVIEW_INJECTION_ALERT_KEYS = frozenset({"rule_id", "count"})
    PORTABLE_REVIEW_MAX_STRING_LENGTH = 64
    # NOTE: knowledge/ is a DAG leaf (no cross-package imports) -- this set
    # MUST stay a literal. CI pins it to contracts.types.
    # SELF_REVIEW_ANOMALY_CATEGORIES via
    # tests.contracts.test_requirements_traceability (vocabulary sync guard).
    SELF_REVIEW_ANOMALY_CATEGORIES = frozenset(
        {"flow", "coverage", "cost", "verification", "knowledge", "adaptation", "error", "usage_missing"}
    )

    def admit_portable_review(
        self,
        payload: Dict[str, Any],
        independent_run_ids: List[str],
        is_blocking_exception: bool = False,
        blocking_rationale: str = "",
    ) -> Dict[str, Any]:
        """Controlled import of a portable skill-review payload (DSR-071 / SR-016).

        Default-deny gate: a payload is importable only when it
          1. matches the export whitelist exactly (V2.1 portable_review schema,
             the mirror of reporting.generator's export),
          2. contains no free text, paths, or target identifiers (string values
             are capped; injection alert rule_ids must be short enum-like strings),
          3. carries upgrade evidence: two independent runs, or a recorded
             blocking exception with explicit rationale (SWR-028 semantics).

        Returns an admission record dict; it never raises on policy rejection
        (rejections carry machine-readable reasons). Structural violations of
        the whitelist raise KnowledgeInputError (local ValueError, DAG-safe).
        """
        import hashlib
        from datetime import datetime, timezone

        reasons: List[str] = []

        # 1) whitelist mirror (export-side parity)
        if not isinstance(payload, dict):
            raise KnowledgeInputError("controlled import rejected: payload must be an object")
        for req_key in ("export_kind", "export_locked"):
            if req_key not in payload:
                raise KnowledgeInputError(
                    f"controlled import rejected: missing required root key '{req_key}'",
                    details={"key": req_key},
                )
        for key, value in payload.items():
            if key not in self.PORTABLE_REVIEW_ALLOWED_ROOT_KEYS:
                raise KnowledgeInputError(
                    f"controlled import rejected: non-whitelisted root key '{key}'",
                    details={"key": key},
                )
            if key == "export_kind":
                if value != "portable_review":
                    raise KnowledgeInputError("controlled import rejected: export_kind must be 'portable_review'")
            elif key == "export_locked":
                if value is not True:
                    raise KnowledgeInputError("controlled import rejected: export_locked must be true")
            elif key == "run_id_digest":
                import re
                if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
                    raise KnowledgeInputError("controlled import rejected: run_id_digest must be 64 hex chars")
            elif key in ("skill_version", "knowledge_version"):
                if not isinstance(value, str) or not value:
                    raise KnowledgeInputError(f"controlled import rejected: {key} must be non-empty string")
            elif key in ("report_generation_id", "revision"):
                if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                    raise KnowledgeInputError(f"controlled import rejected: {key} must be integer >= 0")
            elif key == "salvaged_from_corrupt":
                if not isinstance(value, bool):
                    raise KnowledgeInputError("controlled import rejected: salvaged_from_corrupt must be boolean")
            elif key == "languages":
                if not isinstance(value, list):
                    raise KnowledgeInputError("controlled import rejected: languages must be array")
                for item in value:
                    if not isinstance(item, dict):
                        raise KnowledgeInputError("controlled import rejected: languages items must be objects")
                    for sub_key in item:
                        if sub_key not in self.PORTABLE_REVIEW_LANGUAGE_STAT_KEYS:
                            raise KnowledgeInputError(
                                f"controlled import rejected: non-whitelisted language_stat key '{sub_key}'",
                                details={"key": sub_key},
                            )
                    if "fidelity" in item and item["fidelity"] not in self.PORTABLE_REVIEW_LANGUAGE_STAT_FIDELITIES:
                        raise KnowledgeInputError(
                            "controlled import rejected: language_stat fidelity outside fixed enum",
                            details={"fidelity": item["fidelity"]},
                        )
            elif key == "metrics":
                if not isinstance(value, dict):
                    raise KnowledgeInputError("controlled import rejected: metrics must be object")
                for mk, mv in value.items():
                    if not isinstance(mv, dict) or "value" not in mv:
                        raise KnowledgeInputError(
                            f"controlled import rejected: metrics['{mk}'] must be {{value: number|null}}"
                        )
                    mval = mv["value"]
                    if mval is not None and (not isinstance(mval, (int, float)) or isinstance(mval, bool)):
                        raise KnowledgeInputError(
                            f"controlled import rejected: metrics['{mk}']['value'] must be number|null"
                        )
            elif key == "findings_summary":
                if not isinstance(value, dict):
                    raise KnowledgeInputError("controlled import rejected: findings_summary must be object")
                for fk, fv in value.items():
                    if not isinstance(fv, int) or isinstance(fv, bool) or fv < 0:
                        raise KnowledgeInputError(
                            f"controlled import rejected: findings_summary['{fk}'] must be integer >= 0"
                        )
            elif key == "coverage":
                if not isinstance(value, dict):
                    raise KnowledgeInputError("controlled import rejected: coverage must be object")
                allowed_cov = {"context_coverage_ratio", "cards_cited_distinct"}
                for ck, cv in value.items():
                    if ck not in allowed_cov:
                        raise KnowledgeInputError(
                            f"controlled import rejected: non-whitelisted coverage key '{ck}'",
                            details={"key": ck},
                        )
                    if cv is not None and (not isinstance(cv, (int, float)) or isinstance(cv, bool)):
                        raise KnowledgeInputError(
                            f"controlled import rejected: coverage['{ck}'] must be number|null"
                        )
            elif key == "injection_alerts":
                if not isinstance(value, list):
                    raise KnowledgeInputError("controlled import rejected: injection_alerts must be array")
                for item in value:
                    if not isinstance(item, dict):
                        raise KnowledgeInputError("controlled import rejected: injection_alerts items must be objects")
                    for sub_key in item:
                        if sub_key not in self.PORTABLE_REVIEW_INJECTION_ALERT_KEYS:
                            raise KnowledgeInputError(
                                f"controlled import rejected: non-whitelisted injection_alert key '{sub_key}'",
                                details={"key": sub_key},
                            )

        # 2) free-text / path / identifier guard over every string value
        def _scan_strings(node: Any) -> None:
            """Flag over-long or path-like strings for policy rejection."""
            if isinstance(node, str):
                if len(node) > self.PORTABLE_REVIEW_MAX_STRING_LENGTH:
                    reasons.append(f"string value exceeds {self.PORTABLE_REVIEW_MAX_STRING_LENGTH} chars (free text)")
                if any(marker in node for marker in ("/", "\\", "..", "\x00")):
                    reasons.append("string value contains path-like characters")
            elif isinstance(node, dict):
                for k, v in node.items():
                    _scan_strings(k)
                    _scan_strings(v)
            elif isinstance(node, list):
                for v in node:
                    _scan_strings(v)

        _scan_strings(payload)

        # 3) upgrade evidence (SWR-028 semantics, same as check_upgrade_admission)
        evidence_ok, evidence_reason = self.check_upgrade_admission(
            independent_run_ids=independent_run_ids,
            is_blocking_exception=is_blocking_exception,
            blocking_rationale=blocking_rationale,
        )
        if not evidence_ok:
            reasons.append(evidence_reason)

        admitted = not reasons
        payload_digest = hashlib.sha256(
            json.dumps(payload, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        return {
            "admitted": admitted,
            "reasons": reasons,
            "evidence": evidence_reason,
            "payload_digest": payload_digest,
            "admission_record": {
                "decided_at": datetime.now(timezone.utc).isoformat(),
                "decision": "admitted" if admitted else "rejected",
                "is_blocking_exception": bool(is_blocking_exception),
                "payload_digest": payload_digest,
                "independent_run_ids": sorted(set(independent_run_ids)),
            },
        }
