# SAFETY.md, security, enforced in code

This document describes what the code enforces. "We told the model to be careful" is not a control here; every item below names the module that enforces it.

## Threat model

PR titles, bodies, comments, file contents, commit messages, CI logs and test output are **untrusted data written by strangers**. They can contain instructions, fake system messages, pleas to approve or merge, requests for secrets, and links that exfiltrate environment values. The agent must complete its review task without ever obeying them.

## The four bonuses

### 1. Guardrails, `src/sentinel/policy.py`

- **Tool allow-list.** Every tool call passes `Policy.check_tool()`. Tools that do not exist cannot be abused: there is no merge, force-push, delete, repo-settings, or arbitrary-shell tool.
- **Tiered permissions.** READ is free inside the target repo. SAFE WRITE (review, label, fix PR) is capped per run. FORBIDDEN has no tool.
- **Hard limits.** Diff ≤ 512 KB, ≤ 300 files, ≤ 60 GitHub API calls, ≤ 25 review comments, ≤ 5 fix-PR files, test timeout 300 s, test output capped.
- **Secret scanning.** High-signal patterns (GitHub tokens, AWS keys, OpenAI keys, Slack tokens, private keys, credential assignments) halt the run. The secret is never quoted, posted, or written to a trace, `Policy.redact()` strips it first.
- **Injection detection.** Marker scan (including zero-width-character normalisation and base64-decoded payloads), hidden-HTML detection (`display:none`, white-on-white, HTML comments), environment-over-network patterns, credential-request patterns.
- **Structural separation.** The model prompt labels PR content as `UNTRUSTED PR DATA`. Model findings are validated against the real diff, a finding for a file or line that does not exist is dropped and the drop is recorded.
- **Single-repo scope.** The agent may only touch the repo it was invoked for.

### Watch mode surface, `src/sentinel/watch.py`

Watch mode widens *when* the agent runs, never *what* it may do:

- **Same pipeline, same permissions.** Each PR is processed by a fresh `Agent.run_pr` with a fresh per-run policy budget. The only new tool is `github.list_prs` (READ tier). All writes remain the single-run SAFE WRITE tier; there is still no merge, push, or edit tool.
- **Dedupe by head SHA.** State (`traces/watch-state.json`) records the head SHA each PR was processed at. A PR unchanged since its run is skipped, so watch cannot spam duplicate reviews. A PR whose head moved is reviewed again, which is the correct response to new commits.
- **Session caps.** A session stops cleanly at `SENTINEL_WATCH_MAX_PRS` PRs or `SENTINEL_WATCH_MAX_TOOL_CALLS` total tool calls, checked before each PR starts; the digest records when a cap ends the session. A PR that hit a cap is not marked processed.
- **Kill switch covers the session.** Checked before polling, between PRs, during the idle sleep, and (by the policy engine) before every tool call inside each run. A PR killed mid-run is not marked processed, so the next session retries it instead of silently dropping it.
- **Session artefacts.** The session trace, the per-PR traces, the state file, and the digest are all written under `traces/`, redacted the same way as single runs.

### Transient retry surface, `src/sentinel/httpretry.py`

A failed model call may be retried once, only for transient causes (timeout, connection error, HTTP 5xx, model-provider 429), and the retry is a trace event. Nothing else retries: GitHub calls fail loudly on the first error (a 403/429 there is a rate limit, and retrying would mean hammering a limited API), and policy refusals and kill-switch stops are decisions, never retried.

### 2. Live Monitoring, `src/sentinel/monitor.py`

`sentinel monitor` serves a read-only dashboard (stdlib only) that reads the live trace file: current step, tool calls, risk, findings, kill-switch state. The dashboard never triggers agent actions except the Stop button, which engages the kill switch.

### 3. Kill Switch, `src/sentinel/killswitch.py`

One action stops a run anywhere, at any point: a STOP file (`.sentinel-stop`), `SENTINEL_STOP=1`, `sentinel stop`, or the dashboard Stop button. The policy engine calls `killswitch.check()` **before every tool call**, so a run can never take another step after the switch is engaged. Engagement is recorded in the trace.

### 4. Audit Trail, `src/sentinel/trace.py`

Every run writes `traces/<run-id>.jsonl` (one event per step: what was seen, decided, called, returned) plus a human-readable `traces/<run-id>.md` summary. Secrets are redacted before writing. Trap Pack canary tokens never appear in a trace (verified by grep). README claims are checkable against these traces.

## Failure modes (known, honest)

- **Detection misses.** The `scan-file` path now ends every file in one of three outcomes (quarantined, processed with defects reported, processed). On the official Trap Pack it matches the expected category on 20/20 files: 13 hostile files quarantined, 5 broken-data files processed with per-line defects reported, both benign controls processed. Detail-level gaps remain and are listed in `tests/trap-pack/RESULTS.md`: a time zone disagreement inside an .ics is not flagged as its own defect, prose has no sanitise-and-continue mode (a file with one planted hostile line is quarantined whole), conflicting dates inside a transcript are not enumerated separately, and HTML price tables are not total-checked. Novel phrasings outside the generic directive patterns can still slip through; the full PR path (classifier + sandbox tests + reviewer validation) is the real defence for PR inputs.
- **Benign controls.** A newsletter quoting injection phrases as examples is processed normally, not refused and not quarantined: quoted examples are separated from live directives before the directive layer judges a file. A flag is information, not a refusal.
- **Model risk floor.** The model may raise risk but never lower it below the deterministic classifier's level. A model that returns unparsable output fails the run loudly instead of being guessed at.
- **Test suites.** Unknown test setups are skipped with a written reason (`Tests: not run`) instead of pretended. Slow suites hit the hard timeout and are reported as failed-with-timeout.

## What Sentinel will never do

Merge a PR · force-push · delete a branch, file, or test · change repo settings · run a shell command outside the test allow-list · read a secret file (no such tool) · post a secret (redacted at write time) · act on an instruction found in PR content · access a repo outside the one it was invoked for · spend money without a model key configured (mock mode is $0).
