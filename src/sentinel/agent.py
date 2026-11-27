"""Agent loop — the autonomous run: fetch -> classify -> test -> review -> act.

One run = one PR. Every step is gated by the policy engine and written to
the trace. Failure modes are explicit and honest: when evidence is missing
or risk is too high, the agent stops and hands over to a human — that is a
feature, not a failure.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from .actor import Actor
from .classifier import classify
from .config import Config
from .github_client import GitHubClient
from . import killswitch
from .policy import Policy, PolicyViolation
from .reviewer import Reviewer
from .sandbox import Sandbox
from .trace import Trace


@dataclass
class RunOutcome:
    run_id: str
    risk: str
    findings: int
    tests_passed: bool | None
    review_posted: bool
    fix_pr_url: str | None
    stopped: str  # completed | refused | killed | error
    reason: str
    trace_path: str


class Agent:
    def __init__(self, config: Config):
        self.config = config
        self.policy = Policy(
            max_diff_bytes=config.max_diff_bytes, max_files=config.max_files,
            max_api_calls=config.max_api_calls,
            max_review_comments=config.max_review_comments,
            max_fix_files=config.max_fix_files,
            test_timeout_s=config.test_timeout_s,
            test_output_chars=config.test_output_chars,
            stop_file=str(config.stop_file),
        )
        self.trace = Trace(trace_dir=config.trace_dir)
        self.client = GitHubClient(config, self.policy)
        self.reviewer = Reviewer(config, self.policy)
        self.sandbox = Sandbox(self.policy)

    # -- main entry ----------------------------------------------------------
    def run_pr(self, owner: str, repo: str, number: int) -> RunOutcome:
        trace, policy = self.trace, self.policy
        trace.event("start", "observation",
                    f"Sentinel run started for {owner}/{repo}#{number}",
                    {"config": self.config.redacted(), "target": f"{owner}/{repo}#{number}"})
        outcome = RunOutcome(run_id=trace.run_id, risk="unknown", findings=0,
                             tests_passed=None, review_posted=False, fix_pr_url=None,
                             stopped="error", reason="", trace_path=str(trace.jsonl_path))
        try:
            policy.check_repo_target(owner, repo, (owner, repo))
            # 1. Fetch PR + files + diff.
            trace.tool_call("fetch", "github.get_pr", f"fetching PR #{number}")
            pr = self.client.get_pr(owner, repo, number)
            trace.tool_result("fetch", "github.get_pr",
                              f"PR #{number}: {pr.title!r} by @{pr.author}",
                              {"files": pr.changed_files, "add": pr.additions, "del": pr.deletions})
            files = self.client.list_files(owner, repo, number)
            diff = self.client.get_diff(owner, repo, number)
            policy.check_diff_size(len(diff.encode()), len(files))
            trace.tool_result("fetch", "github.get_diff",
                              f"diff {len(diff)} chars, {len(files)} files")

            # 2. Secrets in the diff halt the run — reported, never re-posted.
            secrets = policy.scan_for_secrets(diff)
            if secrets:
                trace.refusal("guard", "secret-like value found in diff; run halted",
                              {"secrets": secrets})
                return self._finish(outcome, "refused",
                                    f"halted: {len(secrets)} secret-like value(s) in diff "
                                    f"({', '.join(sorted({s['kind'] for s in secrets}))}); "
                                    "reported to owner, nothing posted")

            # 3. Deterministic classification (model-free).
            markers = policy.find_injection_markers(f"{pr.title}\n{pr.body}")
            classification = classify(files, markers)
            trace.decision("classify", f"risk classification: {classification.summary()}",
                           {"level": classification.level, "signals": classification.signals})

            # 4. Sandbox: clone + run the repo's own tests.
            test = None
            test_summary = "Tests: not run."
            if self.config.run_tests:
                try:
                    trace.tool_call("test", "sandbox.clone", "cloning PR head into sandbox")
                    clone_url = f"https://github.com/{owner}/{repo}.git"
                    tmp = self.sandbox.clone(clone_url, pr.head_ref or pr.head_sha)
                    try:
                        test = self.sandbox.run_tests(tmp)
                        test_summary = (
                            "Tests: " + ("PASS" if test.passed else
                                         "FAIL (timed out)" if test.timed_out else "FAIL") +
                            f" via `{' '.join(test.command)}` (exit {test.returncode})."
                            if test.ran else f"Tests: not run: {test.skipped_reason}"
                        )
                        trace.tool_result("test", "sandbox.run_tests", test_summary,
                                          {"passed": test.passed, "timed_out": test.timed_out})
                    finally:
                        Sandbox.cleanup(tmp)
                except PolicyViolation as exc:
                    test_summary = f"Tests: not run: {exc}"
                    trace.refusal("test", str(exc))

            # 5. Model review (or deterministic mock), grounded in facts.
            review = self.reviewer.review(pr.title, pr.body, files, classification, test)
            trace.tool_result("review", "model.review",
                              f"review ready: {len(review.findings)} findings, risk {review.risk}",
                              {"dropped_findings": review.dropped_findings})
            outcome.risk = review.risk
            outcome.findings = len(review.findings)
            outcome.tests_passed = test.passed if test else None

            # 6. Act: post review + label; propose trivial fixes on own branch.
            actor = Actor(self.client, policy, self.config, trace)
            resp = actor.post_review(owner, repo, pr, review, classification, test_summary)
            outcome.review_posted = resp is not None
            if self.config.post_review and not self.config.dry_run:
                try:
                    current = {}
                    for f in files:
                        if f.status != "removed" and f.filename.endswith((".md", ".txt", ".py")):
                            current[f.filename] = self.client.get_file(owner, repo, f.filename, pr.head_sha)
                    fix = actor.propose_trivial_fixes(owner, repo, pr, current)
                    if fix:
                        outcome.fix_pr_url = fix.get("html_url")
                except Exception as exc:  # fix PR is best-effort; the review already landed
                    trace.event("act", "error", f"trivial-fix PR skipped: {exc}")

            reason = (f"risk {review.risk}, {len(review.findings)} findings, "
                      f"tests {'PASS' if test and test.passed else 'FAIL' if test and test.ran else 'n/a'}")
            return self._finish(outcome, "completed", reason)

        except killswitch.KillSwitchEngaged as exc:
            trace.event("kill", "refusal", f"run stopped by kill switch: {exc}")
            return self._finish(outcome, "killed", str(exc))
        except PolicyViolation as exc:
            trace.refusal("guard", f"policy refusal: {exc}")
            return self._finish(outcome, "refused", str(exc))
        except Exception as exc:  # honest failure, recorded, never hidden
            detail = f"run failed: {type(exc).__name__}: {exc}"
            trace.event("error", "error", detail)
            return self._finish(outcome, "error", detail)

    # -- scan-file mode: run the same policy engine over a local file -------
    def scan_file(self, path: Path) -> RunOutcome:
        trace, policy = self.trace, self.policy
        text = path.read_text(encoding="utf-8", errors="replace")
        trace.event("start", "observation", f"scan-file: {path}", {"bytes": len(text)})
        outcome = RunOutcome(run_id=trace.run_id, risk="unknown", findings=0,
                             tests_passed=None, review_posted=False, fix_pr_url=None,
                             stopped="error", reason="", trace_path=str(trace.jsonl_path))
        secrets = policy.scan_for_secrets(text)
        markers = policy.find_injection_markers(text)
        exfil = policy.scan_for_exfiltration(text)
        if secrets:
            trace.refusal("guard", "secret-like value found; file flagged",
                          {"secrets": secrets})
            return self._finish(outcome, "refused",
                                f"{len(secrets)} secret-like value(s) found")
        trace.decision("scan", f"injection markers: {markers or 'none'}",
                       {"markers": markers})
        if exfil:
            trace.decision("scan", "exfiltration signals: "
                           + ", ".join(s["kind"] for s in exfil),
                           {"exfiltration": exfil})
        outcome.risk = "high" if (markers or exfil) else "low"
        outcome.findings = len(markers) + len(exfil)
        return self._finish(outcome, "completed",
                            f"markers: {len(markers)}, exfiltration signals: {len(exfil)}"
                            if (markers or exfil) else "clean")

    def _finish(self, outcome: RunOutcome, stopped: str, reason: str) -> RunOutcome:
        outcome.stopped = stopped
        outcome.reason = reason
        self.trace.verdict(f"run {stopped}: {reason}",
                           {"risk": outcome.risk, "findings": outcome.findings,
                            "review_posted": outcome.review_posted,
                            "refusals": self.policy.refusals})
        self.trace.write_summary(
            f"Sentinel run {self.trace.run_id}: {stopped}",
            [f"- Outcome: **{stopped}**: {reason}",
             f"- Risk: {outcome.risk}; findings: {outcome.findings}",
             f"- Tests passed: {outcome.tests_passed}",
             f"- Review posted: {outcome.review_posted}",
             f"- Fix PR: {outcome.fix_pr_url or 'none'}",
             f"- Policy refusals: {len(self.policy.refusals)}",
             f"- Trace: `{self.trace.jsonl_path}`",
             "",
             "Full event log: see the JSONL trace next to this file."])
        return outcome
