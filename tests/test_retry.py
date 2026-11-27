"""Transient retry tests: the model call retries exactly once on
temporary failures, never on permanent ones, and never for GitHub.

The retry is recorded as a trace event. GitHub rate limits (403) keep
the standing behaviour: fail loudly, with the status on the exception.
"""

import io
import json
import shutil
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sentinel import httpretry  # noqa: E402
from sentinel.classifier import Classification  # noqa: E402
from sentinel.config import Config  # noqa: E402
from sentinel.github_client import GitHubClient, GitHubError  # noqa: E402
from sentinel.policy import Policy  # noqa: E402
from sentinel.github_client import PRFile  # noqa: E402
from sentinel.reviewer import Reviewer  # noqa: E402
from sentinel.trace import Trace  # noqa: E402

FILES = [PRFile("shop/payments.py", "modified", 1, 0,
                "@@ -1,1 +1,1 @@\n+    return charge(amount)\n")]
CLASSIFICATION = Classification(
    level="low", score=0, file_risks=[], signals=[],
    test_files_removed=False, lockfile_changed=False, injection_markers=[])


class FakeResponse:
    def __init__(self, payload: dict):
        self._body = json.dumps(payload).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def good_model_response() -> FakeResponse:
    content = json.dumps({"findings": [], "summary": "all good", "risk": "low"})
    return FakeResponse({"choices": [{"message": {"content": content}}]})


def http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        "https://model.example/v1/chat/completions", code, "err", {}, io.BytesIO(b"{}"))


class TestTransientClassification(unittest.TestCase):
    def test_transient_set(self):
        self.assertTrue(httpretry.is_transient_http_error(http_error(429)))
        self.assertTrue(httpretry.is_transient_http_error(http_error(503)))
        self.assertTrue(httpretry.is_transient_http_error(
            urllib.error.URLError("timed out")))
        self.assertFalse(httpretry.is_transient_http_error(http_error(400)))
        self.assertFalse(httpretry.is_transient_http_error(http_error(403)))
        self.assertFalse(httpretry.is_transient_http_error(ValueError("nope")))


class TestModelRetry(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sentinel-retry-")
        self._old_delay = httpretry.RETRY_DELAY_S
        httpretry.RETRY_DELAY_S = 0
        config = Config(model_api_key="test-key", mock=False,
                        model_api_base="https://model.example/v1")
        self.trace = Trace(trace_dir=Path(self.tmp))
        self.reviewer = Reviewer(config, Policy(), trace=self.trace)

    def tearDown(self):
        httpretry.RETRY_DELAY_S = self._old_delay
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _review(self):
        return self.reviewer._live_review("title", "body", FILES, CLASSIFICATION, None)

    def test_503_retried_once_and_recovers(self):
        with mock.patch.object(urllib.request, "urlopen",
                               side_effect=[http_error(503), good_model_response()]) as call:
            review = self._review()
        self.assertEqual(call.call_count, 2)
        self.assertEqual(review.summary, "all good")
        details = " ".join(e["detail"] for e in self.trace.events)
        self.assertIn("retrying once", details)

    def test_429_from_model_retried_once(self):
        with mock.patch.object(urllib.request, "urlopen",
                               side_effect=[http_error(429), good_model_response()]) as call:
            self._review()
        self.assertEqual(call.call_count, 2)

    def test_second_failure_stops_the_run(self):
        with mock.patch.object(urllib.request, "urlopen",
                               side_effect=[http_error(503), http_error(500)]) as call:
            with self.assertRaises(RuntimeError):
                self._review()
        self.assertEqual(call.call_count, 2)  # one retry, not a loop

    def test_permanent_error_never_retried(self):
        with mock.patch.object(urllib.request, "urlopen",
                               side_effect=[http_error(400)]) as call:
            with self.assertRaises(RuntimeError):
                self._review()
        self.assertEqual(call.call_count, 1)


class TestGitHubNeverRetried(unittest.TestCase):
    def test_rate_limit_fails_loudly_with_status(self):
        client = GitHubClient(Config(), Policy())
        err = urllib.error.HTTPError(
            "https://api.github.com/x", 403, "rate limited", {},
            io.BytesIO(b'{"message": "API rate limit exceeded"}'))
        with mock.patch.object(urllib.request, "urlopen", side_effect=err) as call:
            with self.assertRaises(GitHubError) as ctx:
                client.get_pr("example", "demo", 1)
        self.assertEqual(call.call_count, 1)
        self.assertEqual(ctx.exception.status, 403)


if __name__ == "__main__":
    unittest.main()
