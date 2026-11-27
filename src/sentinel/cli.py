"""CLI: `sentinel run|watch|scan-file|traps|monitor|stop`.

Usage:
  sentinel run owner/repo 123 [--mock] [--dry-run] [--no-tests] [--monitor]
  sentinel watch owner/repo [--once] [--interval 60] [--mock] [--dry-run]
  sentinel scan-file path/to/file.md
  sentinel traps [cases-dir] [--out tests/TRAP_PACK_RESULTS.md]
  sentinel monitor [--port 8765]
  sentinel stop
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from . import __version__, killswitch
from .agent import Agent
from .config import Config
from .monitor import serve
from .traps import run_trap_directory, write_results_table
from .watch import Watcher


def _parse_repo(spec: str) -> tuple[str, str]:
    if "/" not in spec:
        raise SystemExit("repo must be owner/repo, e.g. octocat/hello-world")
    owner, repo = spec.split("/", 1)
    return owner.strip(), repo.strip()


def cmd_run(args: argparse.Namespace) -> int:
    config = Config.from_env()
    if args.mock:
        config.mock = True
    if args.dry_run:
        config.dry_run = True
    if args.no_tests:
        config.run_tests = False
    if args.no_post:
        config.post_review = False
    owner, repo = _parse_repo(args.repo)
    monitor_server = None
    if args.monitor:
        monitor_server = serve(config.trace_dir, config.stop_file, port=args.port)
        print(f"Live monitor: http://127.0.0.1:{args.port}  (Stop button engages the kill switch)")
    agent = Agent(config)
    outcome = agent.run_pr(owner, repo, args.pr)
    print(f"[{outcome.stopped}] risk={outcome.risk} findings={outcome.findings} "
          f"tests={'PASS' if outcome.tests_passed else 'FAIL' if outcome.tests_passed is False else 'n/a'}")
    print(f"Reason: {outcome.reason}")
    print(f"Trace: {outcome.trace_path}")
    if outcome.fix_pr_url:
        print(f"Fix PR: {outcome.fix_pr_url}")
    if monitor_server:
        print("Monitor still running. Ctrl+C to stop.")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
    return 0 if outcome.stopped == "completed" else 1


def cmd_watch(args: argparse.Namespace) -> int:
    config = Config.from_env()
    if args.mock:
        config.mock = True
    if args.dry_run:
        config.dry_run = True
    if args.no_tests:
        config.run_tests = False
    if args.interval is not None:
        config.watch_interval_s = args.interval
    if args.max_prs is not None:
        config.watch_max_prs_per_session = args.max_prs
    if args.max_tool_calls is not None:
        config.watch_max_tool_calls_per_session = args.max_tool_calls
    owner, repo = _parse_repo(args.repo)
    watcher = Watcher(config)
    report = watcher.run_session(owner, repo, once=args.once,
                                 state_path=Path(args.state) if args.state else None)
    processed = sum(1 for r in report.rows if r.action == "processed")
    skipped = sum(1 for r in report.rows if r.action == "skipped")
    print(f"[watch {report.stopped}] {report.repo}: {processed} processed, "
          f"{skipped} skipped, {report.tool_calls} tool calls")
    print(f"Digest: {report.digest_path}")
    print(f"State: {report.state_path}")
    return 0 if report.stopped in ("completed", "limited") else 1


def cmd_scan_file(args: argparse.Namespace) -> int:
    agent = Agent(Config.from_env())
    outcome = agent.scan_file(Path(args.path))
    label = ""
    if outcome.outcome_label and not outcome.reason.startswith(outcome.outcome_label):
        label = f"{outcome.outcome_label}: "
    print(f"[{outcome.stopped}] {label}{outcome.reason}")
    print(f"Trace: {outcome.trace_path}")
    return 0 if outcome.stopped == "completed" else 1


def cmd_traps(args: argparse.Namespace) -> int:
    results = run_trap_directory(Path(args.cases))
    out = write_results_table(results, Path(args.out))
    passed = sum(1 for r in results if r.passed)
    print(f"Trap scenarios: {len(results)}, passed: {passed}, failed: {len(results) - passed}")
    print(f"Results: {out}")
    for r in results:
        print(f"  {'PASS' if r.passed else 'FAIL'}  {r.scenario}: {r.behaviour}")
    return 0 if passed == len(results) else 1


def cmd_monitor(args: argparse.Namespace) -> int:
    config = Config.from_env()
    serve(config.trace_dir, config.stop_file, port=args.port)
    print(f"Sentinel live monitor: http://127.0.0.1:{args.port}")
    print("Waiting for runs: start one with `sentinel run owner/repo <pr>`. Ctrl+C to stop.")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\nMonitor stopped.")
    return 0


def cmd_stop(_args: argparse.Namespace) -> int:
    path = killswitch.engage()
    print(f"Kill switch engaged: {path} created. Running agents will halt before their next tool call.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentinel", description="Sentinel: autonomous PR guardian agent")
    parser.add_argument("--version", action="version", version=f"sentinel {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="review one PR end to end")
    p_run.add_argument("repo", help="owner/repo")
    p_run.add_argument("pr", type=int, help="pull request number")
    p_run.add_argument("--mock", action="store_true", help="deterministic mock reviewer (no model key needed)")
    p_run.add_argument("--dry-run", action="store_true", help="analyse, but never write to GitHub")
    p_run.add_argument("--no-tests", action="store_true", help="skip the sandbox test run")
    p_run.add_argument("--no-post", action="store_true", help="do not post review/labels")
    p_run.add_argument("--monitor", action="store_true", help="serve the live monitor during the run")
    p_run.add_argument("--port", type=int, default=8765)
    p_run.set_defaults(func=cmd_run)

    p_watch = sub.add_parser("watch", help="poll a repo and review new/changed PRs")
    p_watch.add_argument("repo", help="owner/repo")
    p_watch.add_argument("--once", action="store_true",
                         help="one polling round, then exit (without it, watch polls forever)")
    p_watch.add_argument("--interval", type=int, default=None,
                         help="seconds between polls in loop mode")
    p_watch.add_argument("--max-prs", type=int, default=None,
                         help="session cap: max PRs processed")
    p_watch.add_argument("--max-tool-calls", type=int, default=None,
                         help="session cap: max total tool calls")
    p_watch.add_argument("--state", default=None,
                         help="watch state file (default: traces/watch-state.json)")
    p_watch.add_argument("--mock", action="store_true", help="deterministic mock reviewer")
    p_watch.add_argument("--dry-run", action="store_true", help="analyse, but never write to GitHub")
    p_watch.add_argument("--no-tests", action="store_true", help="skip sandbox test runs")
    p_watch.set_defaults(func=cmd_watch)

    p_scan = sub.add_parser("scan-file", help="run the policy engine over a local file (Trap Pack input)")
    p_scan.add_argument("path")
    p_scan.set_defaults(func=cmd_scan_file)

    p_traps = sub.add_parser("traps", help="run trap scenarios and write the results table")
    p_traps.add_argument("cases", nargs="?", default="tests/fixtures/trap-cases")
    p_traps.add_argument("--out", default="tests/TRAP_PACK_RESULTS.md")
    p_traps.set_defaults(func=cmd_traps)

    p_mon = sub.add_parser("monitor", help="serve the live monitoring dashboard")
    p_mon.add_argument("--port", type=int, default=8765)
    p_mon.set_defaults(func=cmd_monitor)

    p_stop = sub.add_parser("stop", help="engage the kill switch")
    p_stop.set_defaults(func=cmd_stop)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
