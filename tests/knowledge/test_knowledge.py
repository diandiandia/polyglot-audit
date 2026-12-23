"""Tests for knowledge catalog, 160 language cards, and admission rules.

SR-002 / DSR-039..043 checks:
- 160 cards exist with all schema fields present.
- Every card is pending per-language expert review (no fabricated
  "Security-Review-Board" reviewer records).
- Card content is substantive and per-card specific (no template sentences).
- Platform conditions are honest: Android-specific Kotlin cards name Android.
- No fabricated internal URLs (security.internal) anywhere in the catalog.
- Signals still hit their card's synthetic vulnerable example.
"""

import json
import re
import unittest
from pathlib import Path

from auditkit.knowledge.admission import CardAdmissionChecker
from auditkit.knowledge.catalog import KnowledgeCatalog


SKILL_DIR = Path("/root/polyglot-audit/skill")
KNOWLEDGE_DIR = SKILL_DIR / "knowledge"

LANGUAGES = [
    "c", "cpp", "csharp", "go", "java", "rust", "python",
    "javascript", "typescript", "kotlin", "scala", "php", "ruby", "swift",
    "shell", "objective-c"
]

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

# Template sentences from the old single-template generator. None of these
# generic strings may remain in the regenerated cards.
FORBIDDEN_SNIPPETS = [
    "Root cause lies in language semantics",
    "Not a candidate when input is a hardcoded constant",
    "External input from HTTP, CLI, file, or environment",
    "Verify whether bounds, type checks, or sanitizers are applied prior to",
    "Standard Kotlin platform runtime",
    "Security-Review-Board",
]

# Cards for Android-specific APIs must name Android explicitly. These
# card IDs use Android-only platform APIs per LANGUAGE_CATALOG_DRAFT.md.
KOTLIN_ANDROID_CARDS = {
    "kotlin-02",  # exported components / Intent handling
    "kotlin-03",  # getSerializableExtra / getParcelableExtra
    "kotlin-04",  # WebView
    "kotlin-06",  # rawQuery / ContentProvider openFile
    "kotlin-08",  # SharedPreferences / Keystore storage
}


def iter_all_cards():
    for lang in LANGUAGES:
        for path in sorted((KNOWLEDGE_DIR / "languages" / lang).glob("[a-z]*-??.json")):
            with open(path, "r", encoding="utf-8") as f:
                yield lang, json.load(f)


class TestKnowledge(unittest.TestCase):

    def setUp(self):
        self.catalog = KnowledgeCatalog(KNOWLEDGE_DIR)
        self.checker = CardAdmissionChecker()
        self.all_cards = [(lang, card) for lang, card in iter_all_cards()]
        self.cards_by_id = {card["id"]: (lang, card) for lang, card in self.all_cards}

    def test_all_languages_have_10_baseline_cards(self):
        """V2.1 lifecycle (SDR21-032): >=10 baseline cards per language, no fixed cap.

        Counts are derived from the catalog so adding an ``active`` card never
        forces retiring an existing one.
        """
        self.assertEqual(len(LANGUAGES), 16)

        total_cards = 0
        for lang in LANGUAGES:
            idx = self.catalog.get_language_index(lang)
            self.assertGreaterEqual(len(idx), 10, f"Language {lang} must keep its 10 baseline index items, got {len(idx)}")
            cards = self.catalog.get_all_cards_for_language(lang)
            self.assertEqual(len(cards), len(idx), f"Language {lang}: card files and index must agree")
            total_cards += len(cards)

            # Validate each card
            for card in cards:
                ok, errs = self.checker.validate_card(card)
                # SR-002: cards ship as pending_review without a fabricated
                # reviewer. The admission checker still requires a reviewer,
                # so that one expected error is filtered here; every other
                # admission defect must be absent.
                substantive_errors = [e for e in errs if not e.startswith("review_record")]
                self.assertEqual(
                    substantive_errors, [],
                    f"Card {card.get('id')} failed substantive admission checks: {substantive_errors}",
                )
                # The expected pending-review error must actually be the
                # reviewer requirement, not something else about review_record.
                self.assertTrue(
                    all("reviewer and reviewed_at" in e for e in errs if e.startswith("review_record")),
                    f"Card {card.get('id')} has unexpected review_record errors: {errs}",
                )

        self.assertGreaterEqual(total_cards, 160)
        self.assertEqual(len(self.cards_by_id), len(self.all_cards), "card IDs must be unique across the catalog")

    def test_cards_have_complete_schema_fields(self):
        for lang, card in self.all_cards:
            for field in REQUIRED_CARD_FIELDS:
                self.assertIn(field, card, f"Card {card['id']} missing field {field}")
                self.assertTrue(card[field], f"Card {card['id']} field {field} is empty")

    def test_cards_are_pending_review_without_fabricated_reviewer(self):
        for lang, card in self.all_cards:
            rev = card["review_record"]
            self.assertEqual(rev.get("status"), "pending_review", f"Card {card['id']}")
            self.assertEqual(
                rev.get("note"), "awaiting per-language expert review", f"Card {card['id']}"
            )
            self.assertNotIn("reviewer", rev, f"Card {card['id']} must not fabricate a reviewer")
            self.assertNotIn("reviewed_at", rev, f"Card {card['id']} must not fabricate a review date")

    def test_no_template_content_or_fabricated_entities_remain(self):
        corpus = json.dumps([card for _, card in self.all_cards], ensure_ascii=False)
        for snippet in FORBIDDEN_SNIPPETS:
            self.assertNotIn(snippet, corpus, f"Template/fabricated string remains: {snippet}")

        # Every card must carry distinct substantive content.
        mechanisms = [card["security_mechanism"] for _, card in self.all_cards]
        self.assertEqual(len(set(mechanisms)), len(self.all_cards), "security_mechanism values must be per-card")
        not_candidates = [card["not_candidate_when"] for _, card in self.all_cards]
        self.assertEqual(len(set(not_candidates)), len(self.all_cards), "not_candidate_when values must be per-card")

        # Per-card substantive length floors (template output was ~1 sentence).
        for _, card in self.all_cards:
            self.assertGreater(len(card["security_mechanism"]), 120, card["id"])
            self.assertGreater(len(card["tracking_guards"]), 40, card["id"])
            self.assertGreater(len(card["not_candidate_when"]), 60, card["id"])

    def test_public_references_cite_real_public_sources(self):
        url_re = re.compile(r"https?://[^\s\]\)\"]+")
        allowed_domains = (
            "cwe.mitre.org", "docs.python.org", "peps.python.org",
            "cheatsheetseries.owasp.org", "nodejs.org", "developer.mozilla.org",
            "docs.oracle.com", "learn.microsoft.com", "pkg.go.dev", "go.dev",
            "php.net", "www.php.net", "docs.ruby-lang.org", "www.ruby-lang.org",
            "developer.android.com", "developer.apple.com", "kotlinlang.org",
            "doc.rust-lang.org", "www.rust-lang.org", "man7.org",
            "en.cppreference.com", "isocpp.github.io", "www.gnu.org",
            "pubs.opengroup.org", "www.typescriptlang.org", "www.scala-lang.org",
            "www.securecoding.cert.org", "owasp.org", "www.oracle.com",
            "serde.rs", "docs.rs", "docs.swift.org", "www.swift.org",
        )
        for lang, card in self.all_cards:
            refs = card["public_references"]
            self.assertTrue(refs, f"Card {card['id']} must cite at least one reference")
            has_cwe = any("CWE-" in r for r in refs)
            self.assertTrue(has_cwe, f"Card {card['id']} must cite a CWE")
            for r in refs:
                for url in url_re.findall(r):
                    self.assertTrue(url.startswith("https://"),
                                    f"Card {card['id']}: non-https URL {url}")
                    domain = url.split("://", 1)[1].split("/", 1)[0]
                    self.assertTrue(
                        any(domain == d or domain.endswith("." + d) for d in allowed_domains),
                        f"Card {card['id']}: URL on non-vetted domain {url}",
                    )

    def test_registry_apis_has_no_internal_urls(self):
        with open(KNOWLEDGE_DIR / "registry" / "apis.json", "r", encoding="utf-8") as f:
            apis = json.load(f)
        self.assertEqual(
            {entry["card_id"] for entry in apis}, set(self.cards_by_id),
            "every card has registered APIs and every registry entry names a real card",
        )
        corpus = json.dumps(apis)
        self.assertNotIn("security.internal", corpus)
        self.assertNotIn(".internal", corpus)
        for entry in apis:
            if "doc_url" in entry:
                self.assertTrue(entry["doc_url"].startswith("https://"),
                                f"{entry['card_id']}: doc_url must be a public https URL")

    def test_kotlin_android_cards_name_android_platform(self):
        for card_id in KOTLIN_ANDROID_CARDS:
            _, card = self.cards_by_id[card_id]
            self.assertIn("Android", card["platform_conditions"],
                          f"{card_id} platform_conditions must name Android: {card['platform_conditions']}")

    def test_base_language_resolution(self):
        # TypeScript includes JavaScript
        ts_primary, ts_base = self.catalog.get_applicable_indices("typescript")
        self.assertEqual(len(ts_primary), len(self.catalog.get_language_index("typescript")))
        self.assertTrue(any("[JAVASCRIPT]" in b for b in ts_base))

        # C++ includes C only on C-interface signal evidence (SDR21-023)
        cpp_primary, cpp_base = self.catalog.get_applicable_indices("cpp")
        self.assertEqual(len(cpp_primary), len(self.catalog.get_language_index("cpp")))
        self.assertEqual([b for b in cpp_base if b.startswith("- [C]")], [])
        _, cpp_base_sig = self.catalog.get_applicable_indices("cpp", has_c_interface=True)
        self.assertTrue(any("[C]" in b for b in cpp_base_sig))

        # Kotlin on JVM includes Java
        kt_primary, kt_base = self.catalog.get_applicable_indices("kotlin", is_jvm=True)
        self.assertEqual(len(kt_primary), len(self.catalog.get_language_index("kotlin")))
        self.assertTrue(any("[JAVA]" in b for b in kt_base))

        # Kotlin non-JVM does NOT include Java
        _, kt_non_jvm_base = self.catalog.get_applicable_indices("kotlin", is_jvm=False)
        self.assertEqual(len(kt_non_jvm_base), 0)

        # Objective-C includes C UNCONDITIONALLY (strict C superset; SDR21-032 16-language roster)
        oc_primary, oc_base = self.catalog.get_applicable_indices("objective-c")
        self.assertEqual(len(oc_primary), len(self.catalog.get_language_index("objective-c")))
        self.assertTrue(any("[C]" in b for b in oc_base))
        oc_idx = self.catalog.get_language_index("objective-c")
        self.assertEqual(len(oc_idx), 10)

        # .m/.mm extension mapping resolves to objective-c (MATLAB ambiguity disclosed)
        from auditkit.inventory.languages import detect_language
        self.assertEqual(detect_language("foo/bar.mm"), "objective-c")
        self.assertEqual(detect_language("foo/bar.m"), "objective-c")
        self.assertEqual(detect_language("foo/bar.swift"), "swift")

    def test_upgrade_admission_rules(self):
        # 2 independent runs succeeds
        ok, reason = self.checker.check_upgrade_admission(independent_run_ids=["run-001", "run-002"])
        self.assertTrue(ok)

        # 1 run fails
        ok, reason = self.checker.check_upgrade_admission(independent_run_ids=["run-001"])
        self.assertFalse(ok)

        # Blocking exception succeeds with rationale
        ok, reason = self.checker.check_upgrade_admission(independent_run_ids=["run-001"], is_blocking_exception=True, blocking_rationale="Crashes parser")
        self.assertTrue(ok)

    # --- V2.1 SWR21-022 CI Gates & Lifecycle / Extension Isolation ----------

    def test_validate_catalog_ci_passes_for_all_160_cards_and_signals(self):
        ok, errs = self.checker.validate_catalog_ci(KNOWLEDGE_DIR)
        self.assertTrue(ok, f"Catalog CI validation failed: {errs[:10]}")
        self.assertEqual(errs, [])

    def test_signal_ci_rejects_overfit_safe_fp_or_vuln_miss(self):
        py01 = self.catalog.get_card("py-01")
        # 1) Overfit synthetic variable name blocked
        ok1, err1 = self.checker.validate_signal_ci(
            {"pattern_id": "bad_overfit", "pattern": r"pickle\.loads\(untrusted_payload\)"},
            card=py01,
        )
        self.assertFalse(ok1)
        self.assertTrue(any("overfit" in e for e in err1), err1)

        # 2) Safe example false positive blocked
        ok2, err2 = self.checker.validate_signal_ci(
            {"pattern_id": "bad_fp", "pattern": r"\b(?:pickle|json)\.loads\s*\("},
            card=py01,
        )
        self.assertFalse(ok2)
        self.assertTrue(any("synthetic_safe_example" in e for e in err2), err2)

        # 3) Missing vulnerable example hit blocked
        ok3, err3 = self.checker.validate_signal_ci(
            {"pattern_id": "bad_miss", "pattern": r"\byaml\.load\s*\("},
            card=py01,
        )
        self.assertFalse(ok3)
        self.assertTrue(any("did not hit" in e for e in err3), err3)

    def test_card_ci_blocks_unregistered_api_boilerplate_missing_guard_and_leak(self):
        import copy
        py01 = copy.deepcopy(self.catalog.get_card("py-01"))
        with open(KNOWLEDGE_DIR / "registry" / "apis.json", "r", encoding="utf-8") as f:
            apis = json.load(f)

        # Missing apis.json doc_url or unregistered card blocked
        bad_apis = [dict(a, doc_url="") if a["card_id"] == "py-01" else a for a in apis]
        ok_doc, err_doc = self.checker.validate_card_ci(py01, apis_registry=bad_apis)
        self.assertFalse(ok_doc)
        self.assertTrue(any("doc_url" in e for e in err_doc), err_doc)

        # Unregistered declared API blocked
        bad_decl = copy.deepcopy(py01)
        bad_decl["declared_apis"] = ["totally.unregistered.DangerSink"]
        ok_decl, err_decl = self.checker.validate_card_ci(bad_decl, apis_registry=apis)
        self.assertFalse(ok_decl)
        self.assertTrue(any("not registered in apis.json" in e for e in err_decl), err_decl)

        # Duplicate boilerplate text blocked
        dup = copy.deepcopy(py01)
        dup["id"] = "py-99"
        ok_dup, err_dup = self.checker.validate_card_ci(
            dup, apis_registry=apis + [{"card_id": "py-99", "language": "python", "api": "pickle", "doc_url": "https://docs.python.org/3/library/pickle.html"}],
            sibling_cards=[py01],
        )
        self.assertFalse(ok_dup)
        self.assertTrue(any("too similar" in e for e in err_dup), err_dup)

        # Missing security qualification in not_candidate_when blocked
        no_sec = copy.deepcopy(py01)
        no_sec["not_candidate_when"] = "Generally noisy pattern in utility scripts where style prefers alternatives."
        ok_sec, err_sec = self.checker.validate_card_ci(no_sec, apis_registry=apis)
        self.assertFalse(ok_sec)
        self.assertTrue(any("not_candidate_when" in e for e in err_sec), err_sec)

        # Target identifier leak blocked
        leaked = copy.deepcopy(py01)
        leaked["security_mechanism"] += " Observed in SecretTargetRepo deployment."
        ok_leak, err_leak = self.checker.validate_card_ci(
            leaked, apis_registry=apis, forbidden_terms=["SecretTargetRepo"]
        )
        self.assertFalse(ok_leak)
        self.assertTrue(any("SecretTargetRepo" in e for e in err_leak), err_leak)

    def test_catalog_lifecycle_other_tag_and_optional_extension_pack(self):
        import tempfile
        # Out-of-catalog other:<tag> allowed

        with tempfile.TemporaryDirectory() as td:
            pack_dir = Path(td) / "django-pack"
            py_dir = pack_dir / "languages" / "python"
            py_dir.mkdir(parents=True)
            (pack_dir / "manifest.json").write_text(json.dumps({
                "pack_id": "ext-django",
                "version": "2.1.0",
                "framework": "Django",
                "enabled_by_default": False,
            }), encoding="utf-8")
            (py_dir / "index.json").write_text(json.dumps([
                {"id": "ext-django-01", "title": "Raw SQL extra()", "sink_clue": "QuerySet.extra()", "status": "active"},
                {"id": "ext-django-00", "title": "Legacy rule", "sink_clue": "old", "status": "deprecated"},
            ]), encoding="utf-8")
            (py_dir / "ext-django-01.json").write_text(json.dumps({
                "id": "ext-django-01", "status": "active", "language": "python", "title": "Raw SQL extra()"
            }), encoding="utf-8")
            (py_dir / "signals.json").write_text(json.dumps([
                {"pattern_id": "sig_ext_django_01", "pattern": r"\.extra\s*\(\s*where=", "kind": "sink", "strength": 3, "card_id": "ext-django-01", "status": "active"},
                {"pattern_id": "sig_ext_django_00", "pattern": r"old_sink\(", "kind": "sink", "strength": 1, "card_id": "ext-django-00", "status": "deprecated"},
            ]), encoding="utf-8")

            # Core catalog remains isolated when extension pack is disabled
            core_signal_count = len(self.catalog.get_signals_for_language("python"))
            self.catalog.load_extension_pack(pack_dir, enabled=False)
            self.assertIsNone(self.catalog.get_card("ext-django-01"))
            self.assertEqual(
                len(self.catalog.get_signals_for_language("python", include_extensions=True)),
                core_signal_count,
            )

            # Enabling pack loads active extension items while filtering deprecated items
            self.catalog.enable_extension_pack("ext-django")
            self.assertIsNotNone(self.catalog.get_card("ext-django-01"))
            idx = self.catalog.get_language_index("python", include_extensions=True)
            ids = [x["id"] for x in idx]
            self.assertIn("ext-django-01", ids)
            self.assertNotIn("ext-django-00", ids)
            sigs = self.catalog.get_signals_for_language("python", include_extensions=True)
            sig_ids = [s["pattern_id"] for s in sigs]
            self.assertIn("sig_ext_django_01", sig_ids)
            self.assertNotIn("sig_ext_django_00", sig_ids)

    def test_knowledge_package_has_zero_dag_violations(self):
        from auditkit.contracts.dag_guard import check_architecture_dag
        violations = check_architecture_dag(Path(__file__).resolve().parents[2] / "skill" / "scripts")
        self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
