"""Regression tests for GitHub client response shapes."""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sentinel.config import Config  # noqa: E402
from sentinel.github_client import GitHubClient  # noqa: E402
from sentinel.policy import Policy  # noqa: E402


class TestAddLabels(unittest.TestCase):
    def test_labels_list_response_is_normalised(self):
        # GitHub answers POST /issues/{n}/labels with a JSON array of label
        # objects, not a dict. The first live run (28 Nov) crashed on this;
        # the client must normalise the array instead of asserting a dict.
        stop = str(Path(tempfile.mkdtemp()) / "stop")
        client = GitHubClient(Config(), Policy(stop_file=stop))
        with mock.patch.object(
            GitHubClient, "_post",
            return_value=[{"name": "sentinel:critical-risk"}],
        ) as post:
            out = client.add_labels("o", "r", 1, ["sentinel:critical-risk"])
        self.assertEqual(out["labels"], ["sentinel:critical-risk"])
        post.assert_called_once()


if __name__ == "__main__":
    unittest.main()
