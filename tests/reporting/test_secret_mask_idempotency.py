"""Secret masking must be idempotent and syntax-preserving (G4-3 live discovery).

The ``password``/``secret_key`` value classes originally ran to end-of-token,
so a credential inside shell interpolation (``${VAR:<secret>}``) swallowed the
closing brace on the first pass, and a second pass over JSON-serialized text
consumed the ``\\`` of an escaped quote — corrupting the staged Layer B1
deliverable and tripping the G4-3 identity re-check with an unfixable state.
"""

import json
import unittest

from auditkit.reporting.secret_masker import mask_secrets, mask_tree


class TestMaskIdempotency(unittest.TestCase):

    def test_double_masking_is_identity(self):
        samples = [
            'daemon launched with --auth-pass "${SVC_PW_DEFAULT}" (config line)',
            'password: "hunter2-secret-value"',
            "secret_key = abcdef1234567890abcd",
            'the launcher interpolates both, then the client CLI -a "$PW" authenticates',
            '{"issue": "auth-pass \\"${VAR_PASSWORD:-s3cr3t-value}\\" persists"}',
        ]
        for s in samples:
            once = mask_secrets(s)
            self.assertEqual(
                mask_secrets(once), once, f"second masking pass changed text: {s!r}"
            )

    def test_structural_closers_survive_masking(self):
        out = mask_secrets('pass=${SVC_PASSWORD:-s3cr3t-default}')
        self.assertIn("}", out, "closing brace must survive masking")
        self.assertIn("[REDACTED_PASSWORD]", out)
        self.assertNotIn("s3cr3t-default", out)

    def test_masked_serialized_json_stays_valid(self):
        record = {
            "issue": 'daemon launched with --auth-pass "${VAR:-db-passw0rd-lit}" '
            'and the health probe authenticates with the CLI -a "$VAR"',
        }
        serialized = json.dumps(mask_tree(record))
        # The producer masks per string value BEFORE serialization; the G4-3
        # gate re-masks the serialized bytes and must find nothing to change.
        self.assertEqual(mask_secrets(serialized), serialized)
        json.loads(serialized)  # and the bytes must remain valid JSON

    def test_masked_value_itself_never_rematches(self):
        once = mask_secrets("password: hunter2-secret-value")
        self.assertIn("[REDACTED_PASSWORD]", once)
        self.assertEqual(mask_secrets(once), once)


class TestLanguageTagNormalization(unittest.TestCase):

    def test_bcp47_primary_subtag_resolves_without_fallback(self):
        from auditkit.reporting.i18n import ReportLanguage

        lang = ReportLanguage("zh-CN")
        self.assertEqual(lang.language, "zh")
        self.assertFalse(lang.fallback_applied)
        self.assertEqual(lang.fallback_note, "")

    def test_underscore_variant_resolves_without_fallback(self):
        from auditkit.reporting.i18n import ReportLanguage

        lang = ReportLanguage("en_US")
        self.assertEqual(lang.language, "en")
        self.assertFalse(lang.fallback_applied)

    def test_truly_unknown_language_still_falls_back_with_disclosure(self):
        from auditkit.reporting.i18n import ReportLanguage

        lang = ReportLanguage("xx-YY")
        self.assertEqual(lang.language, "zh")
        self.assertTrue(lang.fallback_applied)
        self.assertIn("xx-YY", lang.fallback_note)


if __name__ == "__main__":
    unittest.main()
