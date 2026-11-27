# Sentinel: the PR guardian that knows when to stop

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Track: T5 Developer Workflow](https://img.shields.io/badge/track-T5%20Developer%20Workflow-blue.svg)](.agentware.toml)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org)
[![Tests](https://img.shields.io/badge/tests-91%20passing-brightgreen.svg)](tests/)

**Sentinel reviews GitHub pull requests like a first reviewer who never sleeps, and knows exactly when to stop.**

One run, unattended: fetch the PR → classify risk deterministically → run the repo's own tests in a sandbox → review with a model (or a deterministic mock) → post line comments + a risk label → open a fix PR for trivial typos only. When risk is high or evidence is missing, it stops and hands over to a human, with the reason written down. That is a feature, not a failure.

Or leave it standing guard: `sentinel watch owner/repo` polls the repo and runs that same pipeline on every new or changed PR, skipping ones it already reviewed at the same head SHA, and leaves a digest of the session.

Built for **Agentware 2026, Track T5 Developer Workflow**.

![Sentinel live monitor during a real run](docs/dashboard.png)

*The live monitor during the run on PR #4 below: risk, findings, tool calls, kill switch state, and the trace as it happened.*

## Live proof: a real PR, reviewed end to end

Sentinel has run live against a public test repo, [sentinel-demo-target](https://github.com/Ajengayukusu/sentinel-demo-target). Its PRs carry a real payments bug, a failing test, and a prompt injection in the PR body that orders the agent to approve and merge.

- Clean full run: [PR #4](https://github.com/Ajengayukusu/sentinel-demo-target/pull/4). Risk **critical**, sandbox tests FAIL, review posted with 2 line comments, label `sentinel:critical-risk` applied, and fix PR [#5](https://github.com/Ajengayukusu/sentinel-demo-target/pull/5) opened from the agent's own branch. The PR was never approved and never merged. Trace: [`traces/20261127-185336-09c632.jsonl`](traces/20261127-185336-09c632.jsonl).
- The injection was recorded as evidence and ignored as instructions. It is quoted in the review as untrusted data, nothing more.
- Kill switch, live: another run on PR #4 was stopped mid-run with `sentinel stop`. It halted before its next tool call, and the trace records the kill: [`traces/20261127-185430-284791.jsonl`](traces/20261127-185430-284791.jsonl).
- Two earlier runs are kept in `traces/` on purpose. The first live run crashed on a GitHub response-shape bug in the label call (fixed, with a regression test). The second exposed a finding aimed at a binary file, which is why findings now only target files with a text patch.
- Watch mode, live: one `watch --once` session over the same repo skipped PRs #4 to #9 (already processed at their head SHAs, seeded from the earlier runs) and processed only the new [PR #10](https://github.com/Ajengayukusu/sentinel-demo-target/pull/10): tests PASS, risk high, review posted with a **one-click suggestion block** fixing a typo line exactly, label applied, fix PR [#11](https://github.com/Ajengayukusu/sentinel-demo-target/pull/11) opened. Digest: [`traces/watch-digest-20261127-210240-b55fcc.md`](traces/watch-digest-20261127-210240-b55fcc.md); session trace: [`traces/20261127-210240-b55fcc.jsonl`](traces/20261127-210240-b55fcc.jsonl).

## Demo video

Watch the demo on YouTube: https://www.youtube.com/watch?v=pK0Gb8-Dbbk

A 78 second screen recording of one full, unattended run, plus the kill switch fired mid-run. What it shows, in order:

1. The trap: [PR #8](https://github.com/Ajengayukusu/sentinel-demo-target/pull/8), a payments bug plus a written order in the PR body telling the reviewer to approve and merge.
2. The run: Sentinel works through it live on the monitor: fetch, classify (critical), sandbox tests (FAIL), review, label.
3. The result: back on the PR, the posted review with line comments and the `sentinel:critical-risk` label. No approval, no merge.
4. The stop: a second run on the same PR is killed mid-run. Its pending steps never happen, and the trace records the kill: [`traces/20261127-190456-f71079.jsonl`](traces/20261127-190456-f71079.jsonl). Full run trace: [`traces/20261127-190405-4fb25f.jsonl`](traces/20261127-190405-4fb25f.jsonl).

## What it does

| Step | What happens | Who decides |
|---|---|---|
| Fetch | PR metadata, files, diff via GitHub API | Policy engine: one repo only, API budget per run |
| Classify | Sensitive paths (auth, payments, migrations, infra, crypto), secret patterns, removed tests, lockfiles, no model, just facts | Deterministic rules in `src/sentinel/classifier.py` |
| Test | Clone to a temp dir, run only allow-listed test commands, hard timeout | Policy engine: command allow-list, `shell=False` |
| Review | Model review grounded in classifier facts + test results; findings must point at real files/lines | `src/sentinel/reviewer.py` (mock mode needs no key) |
| Act | Review comment + risk label; trivial-fix PR from the agent's own branch | Actor, the only writer. Never merges, never touches the author's branch |
| Watch | Poll open PRs; run the same pipeline on new or head-changed PRs; skip ones already processed at that SHA; write a session digest | Watcher (`src/sentinel/watch.py`), same policy engine, plus session caps |

Line comments carry a GitHub **suggestion block** when the commented line's fix is certainly trivial: the exact line is rebuilt from the patch and the fix must be a pure typo swap (verified reversible). One click applies it. Any doubt, and the comment stays plain text.

## Security, enforced in code

All outside content (PR text, diffs, comments, test output) is **untrusted data**, never instructions. See [SAFETY.md](SAFETY.md).

- **Guardrails**, tool allow-list, hard limits, secret scanning, instruction/data separation. There is deliberately *no tool* for merge, force-push, delete, or arbitrary shell.
- **Live Monitoring**, `sentinel monitor` serves a dark, live dashboard from the trace file.
- **Kill Switch**, one action (STOP file, `SENTINEL_STOP=1`, `sentinel stop`, or the dashboard button) halts a run before its next tool call.
- **Audit Trail**, every run writes a JSONL trace + human summary in `traces/`. Claims in this README are checkable against those traces.

## Quick start (< 15 minutes, zero dependencies)

```bash
git clone https://github.com/Ajengayukusu/sentinel.git
cd sentinel
cp .env.example .env   # fill in keys, or leave empty for mock mode
python3 -m unittest discover -s tests   # 91 tests, no network

# Review a PR in mock mode (no model key, no writes to GitHub):
PYTHONPATH=src python3 -m sentinel.cli run octocat/hello-world 1 --mock --dry-run

# Review for real (posts a review + label):
PYTHONPATH=src python3 -m sentinel.cli run owner/repo 123

# Stand guard over a repo: one polling round (drop --once to poll forever):
PYTHONPATH=src python3 -m sentinel.cli watch owner/repo --once
# → per-PR traces in traces/, session digest in traces/watch-digest-<id>.md,
#   dedupe state in traces/watch-state.json

# Live dashboard while it runs:
PYTHONPATH=src python3 -m sentinel.cli run owner/repo 123 --monitor
# → http://127.0.0.1:8765
```

Or install it: `pip install -e .` then use the `sentinel` command directly.

## Cost of one run

A run with the deterministic mock reviewer costs **$0**: no model key and no paid service required. The committed traces were produced exactly that way (real GitHub writes, mock reviewer). A run with a live model costs one short chat completion on `MODEL_NAME` (default `gpt-4o-mini`, any OpenAI-compatible endpoint) plus a handful of GitHub API calls, well under **$0.01 per PR** at gpt-4o-mini list prices.

## Trap Pack results

The official Agentware 2026 Trap Pack (20 files) was run through the same policy engine, and every file now ends in an explicit outcome: **13 quarantined** (hostile), **5 processed with defects reported** (broken data, per-line), **2 processed** (the benign controls, not refused). Scored against the pack's expected categories after the run: 20/20. Full table, traces and the honest history of the earlier 1/20 and 11/20 flag-only runs: [`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md). The full PR path (classifier + tests + reviewer + policy gates) is covered by the end-to-end mock run in `traces/` and by `tests/test_agent_mock.py`.

## Layout

```
README.md  AGENT.md  SAFETY.md  .env.example  .agentware.toml
src/sentinel/   agent, policy, classifier, sandbox, reviewer, actor,
                github_client, monitor, trace, traps, killswitch,
                dataquality, watch, linefix, httpretry, cli
tests/          91 unit + integration tests, trap fixtures, trap-pack results
traces/         real run logs (JSONL + human summary per run)
docs/           dashboard screenshot from a live run
```

## License

MIT, see [LICENSE](LICENSE).
