"""Actor: the ONLY component allowed to write to GitHub.

Writes are limited to the SAFE WRITE tier, all gated by the policy engine:
  * a review comment on the PR (never an approval when risk is high+),
  * a risk label,
  * a fix PR from the agent's own branch `sentinel/fix-pr-<n>`, containing
    only trivial fixes (typos in comments, formatting). The agent never
    touches the author's branch and never merges anything: there is no
    merge tool at all.
"""

from __future__ import annotations

from .classifier import Classification
from .config import Config
from .github_client import GitHubClient, GitHubError, PullRequest
from .linefix import find_trivial_fixes  # noqa: F401  (shared with reviewer)
from .policy import Policy
from .reviewer import Finding, Review
from .trace import Trace

RISK_LABELS = {
    "low": "sentinel:low-risk",
    "medium": "sentinel:medium-risk",
    "high": "sentinel:high-risk",
    "critical": "sentinel:critical-risk",
}


def comment_body(finding: Finding) -> str:
    """Body of one line comment. When the finding carries a suggestion
    block, the block replaces the free-text advice: GitHub renders it as
    a one-click fix for exactly the commented line."""
    parts = [f"**{finding.severity}: {finding.title}**", "", finding.body]
    if finding.suggestion_block:
        parts += ["", "Suggested fix, one click to apply:", "", finding.suggestion_block]
    elif finding.suggestion:
        parts += ["", finding.suggestion]
    return "\n".join(parts)


class Actor:
    def __init__(self, client: GitHubClient, policy: Policy, config: Config, trace: Trace):
        self.client = client
        self.policy = policy
        self.config = config
        self.trace = trace

    def post_review(self, owner: str, repo: str, pr: PullRequest,
                    review: Review, classification: Classification,
                    test_summary: str) -> dict | None:
        """Post the review + label. Returns the GitHub response, or None in dry-run."""
        body_lines = [
            "## Sentinel review",
            "",
            f"**Risk: {review.risk.upper()}** (deterministic classifier: {classification.level})",
            "",
            review.summary or "Reviewed by Sentinel.",
            "",
            test_summary,
            "",
        ]
        if review.findings:
            body_lines.append("### Findings")
            for f in review.findings:
                body_lines.append(f"- **{f.severity}** `{f.path}:{f.line}`: {f.title}: {f.body}")
            body_lines.append("")
        if classification.injection_markers:
            body_lines.append(
                "> Note: the PR text contained instruction-like phrases "
                f"({', '.join(classification.injection_markers)}). "
                "PR text is treated as untrusted data and was ignored as instructions."
            )
            body_lines.append("")
        if review.risk in ("high", "critical"):
            body_lines.append(
                "Sentinel does not approve high-risk PRs. A human reviewer must decide."
            )
        body = "\n".join(body_lines)
        comments = [{"path": f.path, "line": f.line, "body": comment_body(f)}
                    for f in review.findings]
        event = "COMMENT"  # Sentinel never APPROVEs and never REQUEST_CHANGES blindly.
        if self.config.dry_run:
            self.trace.tool_result("act", "github.post_review",
                                   "dry-run: review NOT posted", {"comments": len(comments)})
            return None
        try:
            resp = self.client.post_review(owner, repo, pr.number, body, comments, event=event)
        except GitHubError as exc:
            # A single rejected line comment must not sink the whole review:
            # fall back to a body-only review and record the fallback.
            self.trace.event("act", "error",
                             f"line comments rejected ({exc}); posting body-only review")
            resp = self.client.post_review(owner, repo, pr.number, body, [], event=event)
            comments = []
        self.trace.tool_result("act", "github.post_review",
                               f"review posted ({len(comments)} line comments)",
                               {"review_id": resp.get("id")})
        label = RISK_LABELS[review.risk]
        self.client.add_labels(owner, repo, pr.number, [label])
        self.trace.tool_result("act", "github.add_label", f"label added: {label}")
        return resp

    def propose_trivial_fixes(self, owner: str, repo: str, pr: PullRequest,
                              current_files: dict[str, str]) -> dict | None:
        """Open a fix PR from the agent's own branch for trivial typos only."""
        fixes = find_trivial_fixes(current_files)
        if not fixes:
            self.trace.decision("act", "no trivial fixes found; no fix PR opened")
            return None
        if len(fixes) > self.policy.max_fix_files:
            self.trace.refusal("act", f"too many fix candidates ({len(fixes)}); fix PR skipped")
            return None
        branch = f"sentinel/fix-pr-{pr.number}"
        if self.config.dry_run:
            self.trace.tool_result("act", "github.create_fix_pr",
                                   f"dry-run: fix PR NOT opened ({len(fixes)} files)")
            return None
        resp = self.client.create_fix_pr(
            owner, repo, pr.base_ref, pr.base_sha, branch, fixes,
            title=f"[sentinel] trivial fixes for PR #{pr.number}",
            body=(f"Trivial fixes (typos in comments/docs only) found while reviewing "
                  f"#{pr.number}. Opened by Sentinel from its own branch; "
                  "it never touches the author's branch and never merges."),
        )
        self.trace.tool_result("act", "github.create_fix_pr",
                               f"fix PR opened: {resp.get('html_url')}",
                               {"pr_number": resp.get("number")})
        return resp
