"""Watch mode: Sentinel as a standing guardian, not a one-shot command.

`sentinel watch owner/repo` polls the repo's open PRs and runs the exact
same single-PR pipeline (`Agent.run_pr`) on every PR that is new or whose
head SHA changed since it was last processed. A PR already reviewed at
the same head SHA is skipped, so a standing watch never spams a PR with
duplicate reviews.

Safety posture is unchanged, and the session adds its own hard limits:
  * every PR run is a fresh Agent with a fresh policy budget and its own
    JSONL trace, exactly like a manual `sentinel run`;
  * the session itself is capped (max PRs, max total tool calls), and
    the caps are checked before each PR starts;
  * the kill switch is checked before polling, between PRs, and (via the
    policy engine) before every tool call inside each run, so one STOP
    halts the whole session;
  * watch mode grants no new permission: listing open PRs is a READ
    tool, and all writes remain the single-run SAFE WRITE tier.

The session leaves two artefacts next to the per-PR traces: a state file
(`traces/watch-state.json`, what was processed at which SHA) and a
digest (`traces/watch-digest-<session>.md`, one row per PR seen).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import killswitch
from .agent import Agent, RunOutcome
from .config import Config
from .github_client import OpenPR
from .trace import Trace

STATE_VERSION = 1


@dataclass
class WatchState:
    """Which PRs were processed at which head SHA, per repo."""

    path: Path
    repos: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> "WatchState":
        state = cls(path=path)
        if path.is_file():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and isinstance(raw.get("repos"), dict):
                    state.repos = raw["repos"]
            except (json.JSONDecodeError, OSError):
                pass  # a corrupt state file means "nothing seen yet"
        return state

    def seen_sha(self, repo_key: str, number: int) -> str | None:
        entry = (self.repos.get(repo_key, {}).get("prs", {})
                 .get(str(number)))
        return entry.get("head_sha") if isinstance(entry, dict) else None

    def mark(self, repo_key: str, number: int, head_sha: str,
             run_id: str, risk: str) -> None:
        repo = self.repos.setdefault(repo_key, {"prs": {}})
        repo.setdefault("prs", {})[str(number)] = {
            "head_sha": head_sha,
            "run_id": run_id,
            "risk": risk,
            "processed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": STATE_VERSION, "repos": self.repos},
                                  indent=1, sort_keys=True), encoding="utf-8")
        tmp.replace(self.path)


@dataclass
class DigestRow:
    number: int
    title: str
    url: str
    action: str  # processed | skipped | limited | killed | error
    risk: str = ""
    findings: int = 0
    detail: str = ""
    trace_name: str = ""


@dataclass
class WatchReport:
    session_id: str
    repo: str
    rows: list[DigestRow]
    tool_calls: int
    stopped: str  # completed | killed | limited | error
    digest_path: str
    state_path: str


class Watcher:
    def __init__(self, config: Config,
                 agent_factory: Callable[[], Agent] | None = None,
                 sleep_fn: Callable[[float], None] = time.sleep):
        self.config = config
        self.agent_factory = agent_factory or (lambda: Agent(config))
        self.sleep_fn = sleep_fn

    # -- one polling round ---------------------------------------------------
    def poll_once(self, owner: str, repo: str, state: WatchState,
                  trace: Trace, budget: dict) -> tuple[list[DigestRow], str]:
        """One round: list open PRs, process the new/changed ones.

        `budget` carries the session counters across rounds:
        {"prs": int, "tool_calls": int}. Returns (rows, stop_reason)
        where stop_reason is "" to continue or the session stop cause.
        """
        repo_key = f"{owner}/{repo}"
        rows: list[DigestRow] = []
        killswitch.check(self.config.stop_file)
        lister = self.agent_factory()
        prs = lister.client.list_open_prs(owner, repo)
        budget["tool_calls"] += 1
        trace.event("watch", "observation",
                    f"poll: {len(prs)} open PR(s) in {repo_key}",
                    {"open_prs": [p.number for p in prs]})
        for pr in prs:
            killswitch.check(self.config.stop_file)
            if state.seen_sha(repo_key, pr.number) == pr.head_sha and pr.head_sha:
                trace.event("watch", "decision",
                            f"PR #{pr.number} skipped: already processed at "
                            f"head {pr.head_sha[:12]}",
                            {"pr": pr.number, "head_sha": pr.head_sha})
                rows.append(DigestRow(
                    number=pr.number, title=pr.title, url=pr.html_url,
                    action="skipped",
                    detail="already processed at this head SHA"))
                continue
            if budget["prs"] >= self.config.watch_max_prs_per_session:
                trace.event("watch", "refusal",
                            f"session PR limit reached "
                            f"({self.config.watch_max_prs_per_session}); "
                            f"PR #{pr.number} not started")
                rows.append(DigestRow(
                    number=pr.number, title=pr.title, url=pr.html_url,
                    action="limited", detail="session PR limit reached"))
                return rows, "limited"
            if budget["tool_calls"] >= self.config.watch_max_tool_calls_per_session:
                trace.event("watch", "refusal",
                            f"session tool-call limit reached "
                            f"({self.config.watch_max_tool_calls_per_session}); "
                            f"PR #{pr.number} not started")
                rows.append(DigestRow(
                    number=pr.number, title=pr.title, url=pr.html_url,
                    action="limited", detail="session tool-call limit reached"))
                return rows, "limited"
            rows.append(self._process(owner, repo, pr, state, trace, budget))
            if rows[-1].action == "killed":
                return rows, "killed"
        return rows, ""

    def _process(self, owner: str, repo: str, pr: OpenPR, state: WatchState,
                 trace: Trace, budget: dict) -> DigestRow:
        repo_key = f"{owner}/{repo}"
        agent = self.agent_factory()
        trace.event("watch", "tool_call",
                    f"processing PR #{pr.number} at head {pr.head_sha[:12]}",
                    {"tool": "agent.run_pr", "pr": pr.number})
        outcome: RunOutcome = agent.run_pr(owner, repo, pr.number)
        calls = sum(1 for e in agent.trace.events if e["kind"] == "tool_call")
        budget["tool_calls"] += calls
        budget["prs"] += 1
        trace.event("watch", "tool_result",
                    f"PR #{pr.number}: {outcome.stopped}, risk {outcome.risk}, "
                    f"{outcome.findings} findings, {calls} tool calls",
                    {"tool": "agent.run_pr", "pr": pr.number,
                     "run_id": outcome.run_id, "stopped": outcome.stopped})
        if outcome.stopped == "killed":
            # Not marked as processed: a later session retries this PR.
            return DigestRow(number=pr.number, title=pr.title, url=pr.html_url,
                             action="killed", risk=outcome.risk,
                             findings=outcome.findings,
                             detail="run stopped by kill switch; will retry "
                                    "next session",
                             trace_name=Path(outcome.trace_path).name)
        state.mark(repo_key, pr.number, pr.head_sha, outcome.run_id, outcome.risk)
        state.save()
        action = "processed" if outcome.stopped == "completed" else "error"
        detail = outcome.reason
        if outcome.review_posted:
            detail += "; review posted"
        if outcome.fix_pr_url:
            detail += f"; fix PR: {outcome.fix_pr_url}"
        return DigestRow(number=pr.number, title=pr.title, url=pr.html_url,
                         action=action, risk=outcome.risk,
                         findings=outcome.findings, detail=detail,
                         trace_name=Path(outcome.trace_path).name)

    # -- a whole session -------------------------------------------------------
    def run_session(self, owner: str, repo: str, once: bool = True,
                    state_path: Path | None = None) -> WatchReport:
        config = self.config
        state_file = state_path or (config.trace_dir / "watch-state.json")
        state = WatchState.load(state_file)
        trace = Trace(trace_dir=config.trace_dir)
        repo_key = f"{owner}/{repo}"
        trace.event("start", "observation",
                    f"Sentinel watch session for {repo_key} "
                    f"({'once' if once else 'loop'}, interval "
                    f"{config.watch_interval_s}s)",
                    {"config": config.redacted(), "target": repo_key,
                     "limits": {
                         "max_prs_per_session": config.watch_max_prs_per_session,
                         "max_tool_calls_per_session":
                             config.watch_max_tool_calls_per_session}})
        budget = {"prs": 0, "tool_calls": 0}
        rows: list[DigestRow] = []
        stopped = "completed"
        try:
            while True:
                round_rows, stop = self.poll_once(owner, repo, state, trace, budget)
                rows.extend(round_rows)
                if stop:
                    stopped = stop
                    break
                if once:
                    break
                self._sleep_interruptible(config.watch_interval_s)
        except killswitch.KillSwitchEngaged as exc:
            stopped = "killed"
            trace.event("kill", "refusal", f"watch session stopped: {exc}")
        except Exception as exc:  # honest failure, recorded, never hidden
            stopped = "error"
            trace.event("error", "error",
                        f"watch session failed: {type(exc).__name__}: {exc}")
        digest_path = config.trace_dir / f"watch-digest-{trace.run_id}.md"
        self._write_digest(digest_path, trace, repo_key, rows, budget, stopped, once)
        trace.verdict(f"watch session {stopped}: {budget['prs']} PR(s) processed, "
                      f"{sum(1 for r in rows if r.action == 'skipped')} skipped, "
                      f"{budget['tool_calls']} tool calls",
                      {"processed": budget["prs"], "tool_calls": budget["tool_calls"]})
        trace.write_summary(
            f"Sentinel watch session {trace.run_id}: {stopped}",
            [f"- Repo: {repo_key}",
             f"- PRs processed: {budget['prs']}",
             f"- Tool calls: {budget['tool_calls']}",
             f"- Digest: `{digest_path}`",
             f"- State: `{state_file}`"])
        return WatchReport(session_id=trace.run_id, repo=repo_key, rows=rows,
                           tool_calls=budget["tool_calls"], stopped=stopped,
                           digest_path=str(digest_path), state_path=str(state_file))

    def _sleep_interruptible(self, seconds: int) -> None:
        """Sleep between polls, waking at once when the kill switch fires."""
        for _ in range(max(0, seconds)):
            killswitch.check(self.config.stop_file)
            self.sleep_fn(1)

    @staticmethod
    def _write_digest(path: Path, trace: Trace, repo_key: str,
                      rows: list[DigestRow], budget: dict, stopped: str,
                      once: bool) -> None:
        lines = [
            f"# Sentinel watch digest, {repo_key}",
            "",
            f"Session: `{trace.run_id}` ({'once' if once else 'loop'}), "
            f"ended: {stopped}. PRs processed: {budget['prs']}; "
            f"tool calls: {budget['tool_calls']}.",
            "",
            "| PR | Risk | Findings | Action | Detail | Trace |",
            "|---|---|---|---|---|---|",
        ]
        for r in rows:
            title = r.title.replace("|", "/")[:60]
            label = f"[#{r.number}]({r.url}) {title}" if r.url else f"#{r.number} {title}"
            trace_ref = f"`{r.trace_name}`" if r.trace_name else ""
            detail = r.detail.replace("|", "/")
            lines.append(f"| {label} | {r.risk or ''} | "
                         f"{r.findings if r.action in ('processed', 'error', 'killed') else ''} "
                         f"| {r.action} | {detail} | {trace_ref} |")
        if not rows:
            lines.append("| (none) | | | | no open PRs | |")
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
