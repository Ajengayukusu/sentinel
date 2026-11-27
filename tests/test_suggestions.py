"""Suggestion blocks: a one-click fix is offered only when it is certain.

Certainty means: the commented line can be reconstructed exactly from
the patch, and the fix changes nothing but known typo swaps (checked by
reversing the swap). Anything else stays a plain comment.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sentinel.actor import comment_body  # noqa: E402
from sentinel.classifier import Classification, FileRisk  # noqa: E402
from sentinel.github_client import PRFile  # noqa: E402
from sentinel.linefix import certain_line_fix, find_trivial_fixes  # noqa: E402
from sentinel.reviewer import Finding, Review, line_text_at, mock_review  # noqa: E402

PATCH = (
    "@@ -3,4 +3,5 @@\n"
    " def charge(amount_cents: int) -> dict:\n"
    "     \"\"\"Charge a customer.\"\"\"\n"
    "+    # teh fast path for small carts\n"
    "     if amount_cents < 0:\n"
)
FILES = [PRFile("shop/payments.py", "modified", 1, 0, PATCH)]


class TestLineReconstruction(unittest.TestCase):
    def test_added_line_text(self):
        self.assertEqual(line_text_at(FILES, "shop/payments.py", 5),
                         "    # teh fast path for small carts")

    def test_context_line_text(self):
        self.assertEqual(line_text_at(FILES, "shop/payments.py", 3),
                         "def charge(amount_cents: int) -> dict:")

    def test_line_outside_patch_is_none(self):
        self.assertIsNone(line_text_at(FILES, "shop/payments.py", 99))
        self.assertIsNone(line_text_at(FILES, "other.py", 5))
        self.assertIsNone(line_text_at(
            [PRFile("x.py", "modified", 0, 0, "")], "x.py", 1))


class TestCertainLineFix(unittest.TestCase):
    def test_typo_line_is_certain(self):
        self.assertEqual(certain_line_fix("    # teh fast path"),
                         "    # the fast path")

    def test_clean_line_is_not_offered(self):
        self.assertIsNone(certain_line_fix("    # the fast path"))
        self.assertIsNone(certain_line_fix("return charge(amount)"))
        self.assertIsNone(certain_line_fix("   "))

    def test_fix_is_reversible_and_length_preserving(self):
        line = "we recieve teh seperate file"
        fixed = certain_line_fix(line)
        self.assertEqual(fixed, "we receive the separate file")
        self.assertEqual(len(fixed), len(line))


class TestSuggestionAttachment(unittest.TestCase):
    def _classification(self) -> Classification:
        return Classification(
            level="high", score=2,
            file_risks=[FileRisk(filename="shop/payments.py",
                                 categories=["payments"], reasons=[])],
            signals=[], test_files_removed=False, lockfile_changed=False,
            injection_markers=[])

    def test_mock_review_attaches_block_on_typo_line(self):
        review = mock_review(self._classification(), None, FILES)
        self.assertEqual(len(review.findings), 1)
        finding = review.findings[0]
        self.assertEqual(finding.line, 5)
        self.assertIn("```suggestion", finding.suggestion_block)
        self.assertIn("# the fast path for small carts", finding.suggestion_block)
        body = comment_body(finding)
        self.assertIn("```suggestion", body)

    def test_no_block_when_line_has_no_certain_fix(self):
        finding = Finding(path="shop/payments.py", line=3, severity="low",
                          title="t", body="b", suggestion="advice text")
        review = Review(findings=[finding])
        from sentinel.reviewer import _attach_suggestion_blocks
        _attach_suggestion_blocks(review, FILES)
        self.assertEqual(finding.suggestion_block, "")
        body = comment_body(finding)
        self.assertNotIn("```suggestion", body)
        self.assertIn("advice text", body)

    def test_find_trivial_fixes_still_whole_file(self):
        fixed = find_trivial_fixes({"a.py": "x = 'teh'\n", "b.py": "clean\n"})
        self.assertEqual(fixed, {"a.py": "x = 'the'\n"})


if __name__ == "__main__":
    unittest.main()
