"""Exit-failure classification is channel-aware (live-run lesson).

stdout carries the worker's audit content, which quotes "auth", "403",
"forbidden", "login", "credential", "line 429" constantly -- bare generic
tokens there are worker content, not host diagnostics. One live run
misclassified a non-zero exit whose output quoted such terms as a fatal auth
error and tripped the circuit breaker; the classifier now requires
high-specificity phrases on stdout and accepts generic tokens from stderr
(the host's own channel) only.
"""

import unittest

from auditkit.hosts.retry import classify_exit_failure


class TestChannelAwareClassifier(unittest.TestCase):

    def test_worker_content_with_generic_tokens_is_not_auth(self):
        stdout = (
            '{"records":[{"title":"returns 403 Forbidden when the auth check '
            'fails","steps":[{"line":429,"note":"credential gate bypassed on '
            'login"}]}],"overflow":[]}'
        )
        category, retryable = classify_exit_failure("", 1, stdout=stdout)
        self.assertNotEqual(category, "auth_error")
        self.assertNotEqual(category, "rate_limit")
        self.assertEqual(category, "other")
        self.assertTrue(retryable, "no host-channel diagnostic => retryable")

    def test_high_specificity_auth_phrase_on_stdout_is_auth(self):
        category, retryable = classify_exit_failure(
            "", 1, stdout='{"error":"Invalid API key. Please run /login."}'
        )
        self.assertEqual(category, "auth_error")
        self.assertFalse(retryable)

    def test_generic_auth_token_on_stderr_is_auth(self):
        category, retryable = classify_exit_failure("Error: 401 Unauthorized", 1)
        self.assertEqual(category, "auth_error")
        self.assertFalse(retryable)

    def test_bare_429_in_content_is_not_rate_limit(self):
        category, _ = classify_exit_failure("", 1, stdout="see line 429 of the dispatch table")
        self.assertNotEqual(category, "rate_limit")

    def test_real_rate_limit_signature_is_rate_limit(self):
        category, retryable = classify_exit_failure("", 1, stdout="rate limit exceeded, back off")
        self.assertEqual(category, "rate_limit")
        self.assertTrue(retryable)

    def test_exit_code_429_is_rate_limit(self):
        category, retryable = classify_exit_failure("", 429, stdout="")
        self.assertEqual(category, "rate_limit")
        self.assertTrue(retryable)

    def test_silent_exit_stays_retryable(self):
        category, retryable = classify_exit_failure("", 1, stdout="")
        self.assertEqual(category, "other")
        self.assertTrue(retryable)

    def test_unrecognized_stderr_evidence_stays_conservative(self):
        category, retryable = classify_exit_failure("panic: unexpected interpreter state", 1)
        self.assertEqual(category, "other")
        self.assertFalse(retryable)

    def test_timeout_signature_is_timeout(self):
        category, retryable = classify_exit_failure("", 1, stdout="operation timed out after 1200s")
        self.assertEqual(category, "timeout")
        self.assertTrue(retryable)



class TestRealHostSignatures(unittest.TestCase):
    """Regression anchors for authentic host message shapes (DA-12 lesson)."""

    def test_parenthesized_429_on_stdout_is_rate_limit(self):
        category, retryable = classify_exit_failure(
            "", 1, stdout="APIError: Request rejected (429), retry later"
        )
        self.assertEqual(category, "rate_limit")
        self.assertTrue(retryable)

    def test_bare_line_number_429_still_not_rate_limit(self):
        category, _ = classify_exit_failure("", 1, stdout="see line 429 of the dispatch table")
        self.assertNotEqual(category, "rate_limit")


if __name__ == "__main__":
    unittest.main()
