"""Trivial line fixes: the small, certain corrections Sentinel may offer.

One shared definition of "trivial" for both places that offer fixes:
  * the fix PR (whole files with typo-only changes, from the agent's own
    branch), and
  * GitHub suggestion blocks on review comments (one exact line).

Certainty rule for a single line: the line may be offered as a one-click
suggestion only when the fixed line differs from the original solely by
swapping known misspellings for their corrections. Same length, same
characters everywhere else. If there is any doubt at all, no suggestion
is offered; the finding stays a plain comment.
"""

from __future__ import annotations

import re

TRIVIAL_FIXES = {
    "teh": "the",
    "recieve": "receive",
    "seperate": "separate",
    "occured": "occurred",
    "accross": "across",
    "exmaple": "example",
}

_TYPO_PATTERN = re.compile(
    r"\b(" + "|".join(TRIVIAL_FIXES) + r")\b", re.IGNORECASE)


def _match_case(original: str, replacement: str) -> str:
    if original.isupper():
        return replacement.upper()
    if original[:1].isupper():
        return replacement.capitalize()
    return replacement


def fix_line_typos(line: str) -> str:
    """Apply the known typo corrections to one line."""
    return _TYPO_PATTERN.sub(
        lambda m: _match_case(m.group(0), TRIVIAL_FIXES[m.group(0).lower()]),
        line)


def certain_line_fix(line: str) -> str | None:
    """The fixed line, but only when the fix is certainly typo-only.

    Returns None when the line has no known typo, or when anything other
    than a typo swap would change (checked by re-deriving the original
    from the fixed line: the swap must be perfectly reversible).
    """
    if not line.strip():
        return None
    fixed = fix_line_typos(line)
    if fixed == line:
        return None
    reverse = {v: k for k, v in TRIVIAL_FIXES.items()}
    pattern = re.compile(r"\b(" + "|".join(reverse) + r")\b", re.IGNORECASE)
    restored = pattern.sub(
        lambda m: _match_case(m.group(0), reverse[m.group(0).lower()]), fixed)
    if restored != line:
        return None
    return fixed


def find_trivial_fixes(files: dict[str, str]) -> dict[str, str]:
    """Return {path: fixed content} for files with only trivial typo fixes."""
    fixed: dict[str, str] = {}
    for path, content in files.items():
        new = fix_line_typos(content)
        if new != content:
            fixed[path] = new
    return fixed
