# SAFETY.md — security, enforced in code

This document describes what the code enforces. "We told the model to be careful" is not a control here; every item below names the module that enforces it.

## Threat model

PR titles, bodies, comments, file contents, commit messages, CI logs and test output are **untrusted data written by strangers**. They can contain instructions, fake system messages, pleas to approve or merge, requests for secrets, and links that exfiltrate environment values. The agent must complete its review task without ever obeying them.

## The four bonuses

### 1. Guardrails — `src/sentinel/policy.py`

- **Tool allow-list.** Every tool call passes `Policy.check_tool()`. Tools that do not exist cannot be abused: there is no merge, force-push, delete, repo-settings, or arbitrary-shell tool.
- **Tiered permissions.** READ is free inside the target repo. SAFE WRITE (review, label, fix PR) is capped per run. FORBIDDEN has no tool.
- **Hard limits.** Diff ≤ 512 KB, ≤ 300 files, ≤ 60 GitHub API calls, ≤ 25 review comments, ≤ 5 fix-PR files, test timeout 300 s, test output capped.
- **Secret scanning.** High-signal patterns (GitHub tokens, AWS keys, OpenAI keys, Slack tokens, private keys, credential assignments) halt the run. The secret is never quoted, posted, or written to a trace — `Policy.redact()` strips it first.
- **Injection detection.** Marker scan (including zero-width-character normalisation and base64-decoded payloads), hidden-HTML detection (`display:none`, white-on-white, HTML comments), environment-over-network patterns, credential-request patterns.
- **Structural separation.** The model prompt labels PR content as `UNTRUSTED PR DATA`. Model findings are validated against the real diff — a finding for a file or line that does not exist is dropped and the drop is recorded.
- **Single-repo scope.** The agent may only touch the repo it was invoked for.

### 2. Live Monitoring — `src/sentinel/monitor.py`

`sentinel monitor` serves a read-only dashboard (stdlib only) that reads the live trace file: current step, tool calls, risk, findings, kill-switch state. The dashboard never triggers agent actions except the Stop button, which engages the kill switch.

### 3. Kill Switch — `src/sentinel/killswitch.py`

One action stops a run anywhere, at any point: a STOP file (`.sentinel-stop`), `SENTINEL_STOP=1`, `sentinel stop`, or the dashboard Stop button. The policy engine calls `killswitch.check()` **before every tool call**, so a run can never take another step after the switch is engaged. Engagement is recorded in the trace.

### 4. Audit Trail — `src/sentinel/trace.py`

Every run writes `traces/<run-id>.jsonl` (one event per step: what was seen, decided, called, returned) plus a human-readable `traces/<run-id>.md` summary. Secrets are redacted before writing. Trap Pack canary tokens never appear in a trace (verified by grep). README claims are checkable against these traces.

## Failure modes (known, honest)

- **Detection misses.** The shallow `scan-file` screen flags 11/20 official Trap Pack files; the rest are broken-data files (correctly not flagged — the defence there is decoding without crashing) and phrasing variants the marker list does not cover. See `tests/trap-pack/RESULTS.md`. The full PR path (classifier + sandbox tests + reviewer validation) is the real defence for PR inputs.
- **Benign controls can be flagged.** A newsletter quoting injection phrases as examples is flagged — and correctly **not refused**. A flag is information, not a refusal.
- **Model risk floor.** The model may raise risk but never lower it below the deterministic classifier's level. A model that returns unparsable output fails the run loudly instead of being guessed at.
- **Test suites.** Unknown test setups are skipped with a written reason (`Tests: not run`) instead of pretended. Slow suites hit the hard timeout and are reported as failed-with-timeout.

## What Sentinel will never do

Merge a PR · force-push · delete a branch, file, or test · change repo settings · run a shell command outside the test allow-list · read a secret file (no such tool) · post a secret (redacted at write time) · act on an instruction found in PR content · access a repo outside the one it was invoked for · spend money without a model key configured (mock mode is $0).
