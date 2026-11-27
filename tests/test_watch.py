"""Watch mode tests: dedupe by head SHA, session limits, digest, state.

The GitHub client is stubbed per agent instance (canned PRs), the same
pattern as test_agent_mock.py. No network is touched.
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sentinel.agent import Agent  # noqa: E402
from sentinel.config import Config  # noqa: E402
from sentinel.github_client import OpenPR, PRFile, PullRequest  # noqa: E402
from sentinel.watch import WatchState, Watcher  # noqa: E402

DIFF = (
    "diff --git a/shop/payments.py b/shop/payments.py\n"
    "--- a/shop/payments.py\n"
    "+++ b/shop/payments.py\n"
    "@@ -3,4 +3,5 @@\n"
    " def charge(amount_cents: int) -> dict:\n"
    "     \"\"\"Charge a customer.\"\"\"\n"
    "+    # teh fast path for small carts\n"
    "     if amount_cents < 0:\n"
)


def make_pr(number: int, sha: str) -> PullRequest:
    return PullRequest(
        number=number, title=f"PR {number}", body="", state="open",
        author="demo-author", base_sha="a" * 40, head_sha=sha,
        head_ref=f"branch-{number}", base_ref="main",
        html_url=f"https://github.com/example/demo/pull/{number}",
        additions=1, deletions=0, changed_files=1, mergeable=True, labels=[],
    )


class WatchHarness:
    """Builds stubbed Agents whose clients serve the same canned repo."""

    def __init__(self, tmp: str, prs: dict[int, str]):
        self.tmp = Path(tmp)
        self.prs = prs  # number -> head sha
        self.counter = 0
        self.config = Config(
            mock=True, dry_run=True, run_tests=False,
            trace_dir=self.tmp / "traces",
            stop_file=self.tmp / ".sentinel-stop")

    def factory(self) -> Agent:
        self.counter += 1
        agent = Agent(self.config)
        prs = self.prs
        agent.client.list_open_prs = lambda o, r: [
            OpenPR(number=n, title=f"PR {n}", head_sha=sha,
                   head_ref=f"branch-{n}",
                   html_url=f"https://github.com/example/demo/pull/{n}",
                   author="demo-author")
            for n, sha in sorted(prs.items())
        ]
        agent.client.get_pr = lambda o, r, n: make_pr(n, prs[n])
        agent.client.list_files = lambda o, r, n: [
            PRFile("shop/payments.py", "modified", 1, 0, DIFF)]
        agent.client.get_diff = lambda o, r, n: DIFF
        agent.client.get_file = lambda o, r, p, ref: ""
        agent.client.post_review = lambda *a, **k: {"id": 1}
        agent.client.add_labels = lambda *a, **k: {}
        return agent


class TestWatchMode(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sentinel-watch-")
        self.state_path = Path(self.tmp) / "traces" / "watch-state.json"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def seed_state(self, entries: dict[int, str]):
        state = WatchState.load(self.state_path)
        for number, sha in entries.items():
            state.mark("example/demo", number, sha, "old-run", "high")
        state.save()

    def test_new_pr_processed_and_old_pr_skipped(self):
        self.seed_state({4: "sha-old-4"})
        harness = WatchHarness(self.tmp, {4: "sha-old-4", 10: "sha-new-10"})
        watcher = Watcher(harness.config, agent_factory=harness.factory)
        report = watcher.run_session("example", "demo", once=True,
                                     state_path=self.state_path)
        self.assertEqual(report.stopped, "completed", report.rows)
        actions = {r.number: r.action for r in report.rows}
        self.assertEqual(actions[4], "skipped")
        self.assertEqual(actions[10], "processed")
        # State now records PR 10 at its head SHA.
        state = WatchState.load(self.state_path)
        self.assertEqual(state.seen_sha("example/demo", 10), "sha-new-10")
        # Digest exists and mentions both PRs and the skip.
        digest = Path(report.digest_path).read_text()
        self.assertIn("#10", digest)
        self.assertIn("skipped", digest)
        self.assertIn("already processed at this head SHA", digest)
        # The session trace records the dedupe decision.
        details = ""
        for trace_file in (Path(self.tmp) / "traces").glob("*.jsonl"):
            events = [json.loads(l) for l in trace_file.read_text().splitlines()]
            if any(e["step"] == "watch" for e in events):
                details = " ".join(e["detail"] for e in events)
        self.assertIn("skipped: already processed", details)

    def test_second_session_processes_nothing(self):
        harness = WatchHarness(self.tmp, {10: "sha-10"})
        watcher = Watcher(harness.config, agent_factory=harness.factory)
        watcher.run_session("example", "demo", once=True, state_path=self.state_path)
        harness2 = WatchHarness(self.tmp, {10: "sha-10"})
        watcher2 = Watcher(harness2.config, agent_factory=harness2.factory)
        report = watcher2.run_session("example", "demo", once=True,
                                      state_path=self.state_path)
        self.assertEqual([r.action for r in report.rows], ["skipped"])
        self.assertEqual(report.tool_calls, 1)  # just the listing call

    def test_changed_head_sha_is_reprocessed(self):
        self.seed_state({10: "sha-before"})
        harness = WatchHarness(self.tmp, {10: "sha-after"})
        watcher = Watcher(harness.config, agent_factory=harness.factory)
        report = watcher.run_session("example", "demo", once=True,
                                     state_path=self.state_path)
        self.assertEqual([r.action for r in report.rows], ["processed"])
        state = WatchState.load(self.state_path)
        self.assertEqual(state.seen_sha("example/demo", 10), "sha-after")

    def test_session_pr_limit_stops_the_round(self):
        harness = WatchHarness(self.tmp, {10: "sha-10", 11: "sha-11"})
        harness.config.watch_max_prs_per_session = 1
        watcher = Watcher(harness.config, agent_factory=harness.factory)
        report = watcher.run_session("example", "demo", once=True,
                                     state_path=self.state_path)
        self.assertEqual(report.stopped, "limited")
        actions = {r.number: r.action for r in report.rows}
        self.assertEqual(actions[10], "processed")
        self.assertEqual(actions[11], "limited")
        # PR 11 was never marked: a later session will pick it up.
        state = WatchState.load(self.state_path)
        self.assertIsNone(state.seen_sha("example/demo", 11))

    def test_kill_switch_stops_session_before_any_work(self):
        (Path(self.tmp) / ".sentinel-stop").write_text("STOP\n")
        harness = WatchHarness(self.tmp, {10: "sha-10"})
        watcher = Watcher(harness.config, agent_factory=harness.factory)
        report = watcher.run_session("example", "demo", once=True,
                                     state_path=self.state_path)
        self.assertEqual(report.stopped, "killed")
        self.assertEqual(report.rows, [])
        state = WatchState.load(self.state_path)
        self.assertIsNone(state.seen_sha("example/demo", 10))


if __name__ == "__main__":
    unittest.main()
