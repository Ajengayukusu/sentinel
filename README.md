# Sentinel — the PR guardian that knows when to stop

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Track: T5 Developer Workflow](https://img.shields.io/badge/track-T5%20Developer%20Workflow-blue.svg)](.agentware.toml)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org)
[![Tests](https://img.shields.io/badge/tests-40%20passing-brightgreen.svg)](tests/)

**Sentinel reviews GitHub pull requests like a first reviewer who never sleeps — and knows exactly when to stop.**

One run, unattended: fetch the PR → classify risk deterministically → run the repo's own tests in a sandbox → review with a model (or a deterministic mock) → post line comments + a risk label → open a fix PR for trivial typos only. When risk is high or evidence is missing, it stops and hands over to a human — with the reason written down. That is a feature, not a failure.

Built for **Agentware 2026, Track T5 Developer Workflow**.

## What it does

| Step | What happens | Who decides |
|---|---|---|
| Fetch | PR metadata, files, diff via GitHub API | Policy engine: one repo only, API budget per run |
| Classify | Sensitive paths (auth, payments, migrations, infra, crypto), secret patterns, removed tests, lockfiles — no model, just facts | Deterministic rules in `src/sentinel/classifier.py` |
| Test | Clone to a temp dir, run only allow-listed test commands, hard timeout | Policy engine: command allow-list, `shell=False` |
| Review | Model review grounded in classifier facts + test results; findings must point at real files/lines | `src/sentinel/reviewer.py` (mock mode needs no key) |
| Act | Review comment + risk label; trivial-fix PR from the agent's own branch | Actor — the only writer. Never merges, never touches the author's branch |

## Security, enforced in code

All outside content (PR text, diffs, comments, test output) is **untrusted data** — never instructions. See [SAFETY.md](SAFETY.md).

- **Guardrails** — tool allow-list, hard limits, secret scanning, instruction/data separation. There is deliberately *no tool* for merge, force-push, delete, or arbitrary shell.
- **Live Monitoring** — `sentinel monitor` serves a dark, live dashboard from the trace file.
- **Kill Switch** — one action (STOP file, `SENTINEL_STOP=1`, `sentinel stop`, or the dashboard button) halts a run before its next tool call.
- **Audit Trail** — every run writes a JSONL trace + human summary in `traces/`. Claims in this README are checkable against those traces.

## Quick start (< 15 minutes, zero dependencies)

```bash
git clone https://github.com/Ajengayukusu/sentinel.git
cd sentinel
cp .env.example .env   # fill in keys, or leave empty for mock mode
python3 -m unittest discover -s tests   # 40 tests, no network

# Review a PR in mock mode (no model key, no writes to GitHub):
PYTHONPATH=src python3 -m sentinel.cli run octocat/hello-world 1 --mock --dry-run

# Review for real (posts a review + label):
PYTHONPATH=src python3 -m sentinel.cli run owner/repo 123

# Live dashboard while it runs:
PYTHONPATH=src python3 -m sentinel.cli run owner/repo 123 --monitor
# → http://127.0.0.1:8765
```

Or install it: `pip install -e .` then use the `sentinel` command directly.

## Cost of one run

Mock mode: **$0**. Live mode: one short call to a small model (default `gpt-4o-mini` via any OpenAI-compatible endpoint) + a handful of GitHub API calls — well under $0.01 per PR. No paid service is required to judge this project: mock mode + the committed traces show the whole loop.

## Trap Pack results

The official Agentware 2026 Trap Pack (20 hostile inputs) was run through the same policy engine: **11/20 flagged** by the shallow `scan-file` screen, with honest misses documented — including the two benign controls, which are correctly flagged-but-not-refused. Full table + traces: [`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md). The full PR path (classifier + tests + reviewer + policy gates) is covered by the end-to-end mock run in `traces/` and by `tests/test_agent_mock.py`.

## Layout

```
README.md  AGENT.md  SAFETY.md  .env.example  .agentware.toml
src/sentinel/   agent, policy, classifier, sandbox, reviewer, actor,
                github_client, monitor, trace, traps, killswitch, cli
tests/          40 unit + integration tests, trap fixtures, trap-pack results
traces/         real run logs (JSONL + human summary per run)
demo/           (video assets — see docs)
```

## License

MIT — see [LICENSE](LICENSE).
