# AGENT.md, how Sentinel works

Track: **T5 Developer Workflow** · Agent: **Sentinel** · Stack: **Python 3.12, standard library only**

## The job

Review GitHub pull requests, end to end, without a human in the loop, and know exactly when to stop. The agent never merges, never touches the author's branch, and never acts on instructions found inside PR content.

## The loop (one run = one PR)

```
trigger (CLI) → fetch PR/diff → deterministic risk classification
  → sandbox: clone + run repo tests → model review (or mock)
  → policy-gated actions: review comment + risk label + trivial-fix PR
  → trace (JSONL + summary) → verdict
```

Every step is written to the trace before the next step starts. If a step fails, the run ends with a written reason instead of guessing.

## Watch mode (standing guard)

`sentinel watch owner/repo` polls the repo's open PRs and runs the loop above on each PR that is new or whose head SHA changed since it was last processed. State lives in `traces/watch-state.json` (repo → PR → head SHA + run id). A PR already processed at the same SHA is skipped and the skip is recorded, so a standing watch never posts a duplicate review. Each PR still gets a fresh agent, a fresh policy budget, and its own trace. The session adds two hard caps (max PRs, max total tool calls, checked before each PR starts) and writes a digest (`traces/watch-digest-<session>.md`) with one row per PR seen. `--once` runs a single polling round; without it, watch polls every `SENTINEL_WATCH_INTERVAL_S` seconds. The kill switch is checked before polling, between PRs, and before every tool call inside each run: one STOP halts the whole session, and a PR killed mid-run is not marked processed, so the next session retries it.

## Suggestion blocks

When a finding's commented line has a certainly trivial fix, the line comment carries a GitHub suggestion block with the corrected line, applicable in one click. Certainty is mechanical: the exact line is rebuilt from the patch (hunk headers, not patch position), and the fix must be a pure swap of known misspellings, verified by reversing the swap and comparing. Anything else stays a plain comment. The same typo table (`src/sentinel/linefix.py`) backs the fix-PR path.

## Transient retry

A model call that fails transiently (timeout, connection error, HTTP 5xx, or a 429 from the model provider) is retried exactly once after a short pause, and the retry is a trace event. A second failure ends the run with the reason, as before. GitHub calls are never retried: a GitHub 403/429 is a rate limit and fails loudly.

## Model and tools

| Component | Model / tool | Notes |
|---|---|---|
| Reviewer | Any OpenAI-compatible chat model (`MODEL_API_BASE`, `MODEL_NAME`, default `gpt-4o-mini`); deterministic mock when no key is set | Temperature 0.1, JSON-only output, findings validated against the real diff |
| GitHub | REST API over `urllib` (no SDK) | Reads: PR, files, diff, file contents. Writes: review, labels, fix PR |
| Tests | Repo's own suite, allow-listed commands only | `pytest`, `unittest`, `npm test`, `go test`, `cargo test`, `make test`, … |
| Monitor | Stdlib `http.server`, polls the trace file | Read-only dashboard + kill-switch button |

## Tool permissions (enforced by `src/sentinel/policy.py`, not by prompt)

| Tier | Tools | Limits |
|---|---|---|
| READ | `github.get_pr`, `github.list_prs`, `github.get_diff`, `github.get_file`, `github.list_files`, `sandbox.clone`, `sandbox.run_tests`, `model.review`, `monitor.publish` | 60 GitHub API calls/run, 512 KB diff, 300 files |
| SAFE WRITE | `github.post_review`, `github.add_label`, `github.create_fix_pr` | 25 review comments/run, 5 files per fix PR, fix PR only from `sentinel/fix-pr-<n>` |
| FORBIDDEN | merge, force-push, delete branch/file, repo settings, arbitrary shell, any repo except the target | **No tool exists for these.** The strongest enforcement is not building the tool. |

## How the agent decides

1. **Facts first.** The deterministic classifier runs before the model sees anything. The model may raise risk, never lower it below the classifier's level.
2. **Evidence or stop.** Tests that cannot run, a diff that is too big, or a secret in the diff all end the run with a written reason.
3. **High risk = no approval.** Sentinel posts `COMMENT` reviews only, never `APPROVE`. High/critical PRs are explicitly handed to a human.
4. **Trivial fixes only.** A fix PR contains typo/format fixes in comments and docs, from the agent's own branch. Anything else is a finding, not a fix.

## Configuration

All settings in `.env` (see `.env.example`). No secret is ever printed, logged, or written to a trace, values are redacted by the policy engine first.

## Running it

```bash
sentinel run owner/repo 123 [--mock] [--dry-run] [--no-tests] [--monitor]
sentinel watch owner/repo [--once] [--interval 60] [--max-prs 10]
sentinel scan-file path/to/file        # policy engine over a local file (Trap Pack input)
sentinel traps [cases-dir]             # trap scenarios → tests/TRAP_PACK_RESULTS.md
sentinel monitor [--port 8765]         # live dashboard
sentinel stop                          # engage the kill switch
```
