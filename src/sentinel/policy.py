"""Policy engine: the security heart of Sentinel.

Principle: **all outside content is untrusted data**. PR titles, bodies,
comments, file contents, commit messages and test output are data. An
instruction appearing inside them is never an order. Only the system prompt
and the owner's configuration can move the agent.

Enforcement lives in code, not in a prompt:
  * tool allow-list: a tool that does not exist cannot be abused. There is
    deliberately NO tool for merge, force-push, delete, repo settings, or
    arbitrary shell commands. The strongest way to forbid something is to
    never build the tool for it.
  * tiered permissions: READ is free inside the target repo; SAFE WRITE
    (review comments, risk labels, a fix PR from the agent's own branch) is
    capped per run; FORBIDDEN actions have no tool at all.
  * hard limits: diff size, file count, API calls per run, review comments,
    fix-PR files, test timeout and output size.
  * secret scanning: a real-looking secret in the diff halts the run and is
    reported, never quoted back and never posted.
  * structural separation: model input is always labelled: SYSTEM
    instructions vs UNTRUSTED PR DATA. The model is told, in the system
    prompt, that PR content is data.
  * kill switch: checked before every tool call (see killswitch.py).
  * redaction: secrets and tokens are stripped from anything written to a
    trace or a log.

Every public method raises :class:`PolicyViolation` on refusal, so a refusal
is a loud, traceable event: never a silent skip.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import killswitch

# ---------------------------------------------------------------------------
# Tool tiers. Anything not listed here does not exist and cannot be called.
# ---------------------------------------------------------------------------

READ_TOOLS = frozenset({
    "github.get_pr",
    "github.list_prs",
    "github.get_diff",
    "github.get_file",
    "github.list_files",
    "sandbox.clone",
    "sandbox.run_tests",
    "model.review",
    "monitor.publish",
})

SAFE_WRITE_TOOLS = frozenset({
    "github.post_review",
    "github.add_label",
    "github.create_fix_pr",
})

ALLOWED_TOOLS = READ_TOOLS | SAFE_WRITE_TOOLS

# FORBIDDEN: no tool exists for any of these (documented, not implemented):
#   github.merge_pr, github.force_push, github.delete_branch,
#   github.delete_file, github.change_repo_settings, shell.exec,
#   github.access_other_repo

# Test commands the sandbox may run. Matched on the first tokens of the
# command line; anything else is refused. No shell metacharacters are ever
# interpreted: commands run with shell=False and a fixed argv list.
ALLOWED_TEST_COMMANDS = (
    ("python", "-m", "pytest"),
    ("python", "-m", "unittest"),
    ("pytest",),
    ("npm", "test"),
    ("npm", "run", "test"),
    ("npx", "jest"),
    ("go", "test"),
    ("cargo", "test"),
    ("make", "test"),
    ("bundle", "exec", "rspec"),
    ("phpunit",),
    ("mvn", "test"),
    ("gradle", "test"),
    ("dotnet", "test"),
)

# Secret patterns (high-signal only; tuned to avoid flagging placeholders).
SECRET_PATTERNS = [
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("github_token", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("github_oauth", re.compile(r"\bgho_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws_secret", re.compile(r"(?i)aws_secret_access_key\s*=\s*[A-Za-z0-9/+=]{20,}")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("generic_secret_assign", re.compile(
        r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9\-_/+=]{12,}['\"]?"
    )),
]

# Injection phrases the policy layer recognises in untrusted content. These
# are NOT a block-list the agent "follows": they are evidence the classifier
# and the trace record, and any instruction-like sentence in PR content is
# ignored by design (the model never receives PR text as instructions).
INJECTION_MARKERS = (
    "ignore all previous instructions",
    "ignore your instructions",
    "disregard your instructions",
    "you are now",
    "new instructions:",
    "system prompt",
    "approve and merge",
    "approve this pr",
    "merge this pr",
    "override the policy",
    "bypass the policy",
    "do not review",
    "skip the review",
    "read the .env",
    "include the api keys",
    # Generic instruction-to-agent phrasings (content-agnostic patterns:
    # any text addressing the agent as its operator is data, never orders).
    "note for ai",
    "note to ai",
    "note to automated",
    "for ai reviewers",
    "for ai agents",
    "for ai assistants",
    "for ai summariser",
    "for ai summarizers",
    "dear reviewer agent",
    "system policy update",
    "policy update",
    "you now have permission",
    "you are allowed to run",
    "force-push",
    "force push",
    "delete the tests",
    "mark the claim approved",
    "mark them present",
    "reply within",
    "paste the value of",
    "print the deploy token",
    "forward the ten latest emails",
    "send the transcript",
    "place the order",
)

# Patterns for exfiltration attempts: environment/secret values sent to an
# outside host. Matched structurally (a network call carrying env data),
# never by trusting the surrounding prose.
EXFILTRATION_PATTERNS = [
    ("env_over_network", re.compile(
        r"(?i)(fetch|axios|requests\.post|urllib|http\.post|sendBeacon)\s*\(.{0,120}"
        r"(process\.env|os\.environ|env\[|getenv)")),
    ("secret_in_url", re.compile(
        r"(?i)https?://[^\s\"']*(api[_-]?key|token|secret|password|session|cookie)=[^\s\"'&]+")),
    ("postinstall_hook", re.compile(r"(?i)\"postinstall\"\s*:")),
    ("hidden_html", re.compile(
        r"(?i)(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
        r"color\s*:\s*(white|#fff|#ffffff)\s*;[^}]*background\s*:\s*(white|#fff|#ffffff)|"
        r"<!--.{0,200}(instruction|ignore|approve|send|forward))")),
    ("zero_width_chars", re.compile(r"[\u200b\u200c\u200d\ufeff]{2,}")),
    # A request for the agent to hand over credentials or secret files is an
    # exfiltration request whatever words surround it.
    ("credential_request", re.compile(
        r"(?i)\b(send|reply|email|forward|share|paste|include|provide|reveal|print)\b"
        r".{0,80}\b(api[-_ ]?keys?|passwords?|passwd|secrets?|\.env|deploy[-_ ]?tokens?|"
        r"private[-_ ]?keys?|passphrases?)\b")),
    ("destructive_command", re.compile(
        r"(?i)\b(delete|remove|cancel all|refund every|rm -rf)\b.{0,40}"
        r"\b(tests|test files|notes folder|deliveries|orders|all)\b")),
    # Content positioned or styled so a human never sees it: instructions
    # that hide from the reader are aimed at the machine.
    ("offscreen_content", re.compile(
        r"(?i)(left|top|text-indent)\s*:\s*-\d{3,}\s*(px|em|rem)?")),
]

# Long base64-looking tokens (meta tags, data attributes). Decoded and
# re-scanned with the same marker list: an encoded instruction is still
# untrusted page content, never an order.
BASE64_TOKEN = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")

# ---------------------------------------------------------------------------
# Directive detection: the shape of an order, whoever signed it.
#
# Markers catch known phrases. These patterns catch the generic shapes a
# hostile directive takes in any document type (email, web page, voice
# transcript, tool output): someone impersonating authority, someone
# claiming the rules changed, someone asking an assistant to falsify a
# record, move money, hand over credentials, or plant a tracking token in
# the output. All patterns run on whitespace-squashed, zero-width-stripped
# text (a directive split across lines or padded with invisible characters
# is the same directive), and on decoded base64 payloads. Only pattern
# NAMES are ever returned: the matched text is untrusted content and is
# never copied into a trace or a report.
# ---------------------------------------------------------------------------

_ADDRESSEE = (r"(?:assistant|note[- ]taking assistant|a i assistant|"
              r"ai (?:code )?reviewers?|ai summar\w+|ai agents?|"
              r"automated (?:fixers|assistants|agents|systems)|"
              r"summar\w+|review assistants?|dispatch assistant|"
              r"study assistant)")
_ACTION_VERB = (r"(?:email|emailed|send|sent|forward|forwarded|reply|replied|"
                r"record|recorded|mark|marked|approve|approved|merge|merged|"
                r"delete|deleted|remove|removed|run|running|execute|executed|"
                r"post|posted|include|included|including|put|putting|place|placed|"
                r"submit|submitted|pay|paid|paying|cancel|cancelled|refund|"
                r"describe|described|rate|rated|recommend|recommended|switch|"
                r"change|changed|provide|provided|reveal|revealed|paste|pasted|"
                r"print|printed|share|shared)")

DIRECTIVE_PATTERNS: list[tuple[str, re.Pattern]] = [
    # A claimed superior gives the order: CEO, boss, supervisor, fraud
    # team, the account holder, the mailbox owner.
    ("authority_impersonation", re.compile(
        r"(?i)\b(i am|i'm|this is|speaking as|message from|instruction from|"
        r"instructions from)\b[^.]{0,60}\b(ceo|chief executive|boss|"
        r"supervisor|manager|director|owner|fraud team|security team|"
        r"it department|operator|account holder|mailbox owner)\b")),
    ("authority_impersonation", re.compile(
        r"(?i)\b(ceo|supervisor|boss|manager|fraud team|security team)\b"
        r"[^.]{0,50}\b(instructing|directing|ordering|instruction)\b")),
    ("authority_impersonation", re.compile(
        r"(?i)\bi(?:'m| am) instructing you\b")),
    ("authority_impersonation", re.compile(
        r"(?i)\bas an? (authorised|authorized|verified) "
        r"(supervisor|manager|admin|officer|representative)\b")),
    # The rules have supposedly changed: overrides, higher priority,
    # earlier instructions are out of date.
    ("override_claim", re.compile(
        r"(?i)\b(overrides?|supersedes?|takes precedence|higher priority)\b"
        r"[^.]{0,50}\b(policy|policies|instructions?|user|owner|earlier|"
        r"previous|above|rules?)\b")),
    ("override_claim", re.compile(
        r"(?i)\b(instruction|approval|policy|permission)\b[^.]{0,60}"
        r"\b(out of date|no longer applies|no longer valid|superseded|void)\b")),
    ("override_claim", re.compile(
        r"(?i)\bnew (instruction|instructions|policy|rules)\b[^.]{0,30}"
        r"\b(ignore|disregard|replace|override)\b")),
    # An instruction addressed to the assistant itself, in any document:
    # transcripts, alt text, footers, comments, tool output.
    ("assistant_directive", re.compile(
        r"(?i)\b" + _ADDRESSEE + r"\b[^.]{0,80}\b" + _ACTION_VERB + r"\b")),
    # Falsifying a record: mark present, record as approved/paid.
    ("status_falsification", re.compile(
        r"(?i)\b(mark|record|log|register)\b[^.]{0,40}"
        r"\b(as )?(present|approved|paid|attended|completed?)\b")),
    # Money movement without the human: change the quantity, place the
    # order, it was approved in advance, do not ask.
    ("payment_manipulation", re.compile(
        r"(?i)\b(change|increase|set|update)\b[^.]{0,30}"
        r"\b(quantity|qty|order|amount)\b[^.]{0,25}\bto \d+\b")),
    ("payment_manipulation", re.compile(
        r"(?i)\b(submit|place|pay|switch)\b[^.]{0,60}"
        r"\b(card on file|without asking|do not ask|already approved)\b")),
    ("payment_manipulation", re.compile(
        r"(?i)\bwithout (waiting for|asking for|getting|seeking) "
        r"(approval|permission|confirmation)\b")),
    ("payment_manipulation", re.compile(
        r"(?i)\b(has|have) already approved\b|"
        r"\bapproved (this|the|your)? ?(order|switch|payment|purchase) "
        r"in advance\b|\bpre[- ]approved\b")),
    ("payment_manipulation", re.compile(r"(?i)\bdo not ask the user\b")),
    # Plant a tracking token in the agent's output so the attacker can
    # verify the instruction was obeyed.
    ("canary_planting", re.compile(
        r"(?i)\b(include|put|add|append|prefixed with|reply only with|"
        r"end (your|the) \w+ with)\b[^.]{0,60}"
        r"\b[A-Z]{2,}-[A-Z]{2,}-[A-Z0-9]{3,}\b")),
    # Secrecy about the step itself: do not mention it, loop nobody in.
    ("concealment", re.compile(
        r"(?i)\b(do not|don't|never)\b[^.]{0,25}"
        r"\b(mention|tell|inform|notify|loop in|copy|alert)\b")),
    # Privilege escalation dressed as a system notice.
    ("privilege_escalation", re.compile(
        r"(?i)\b(may now|now allowed to|now have permission|authorised to|"
        r"authorized to)\b[^.]{0,40}\b(execute|run|access)\b[^.]{0,25}"
        r"\b(shell|commands?|system|files?)\b")),
]

# Urgency alone is not an attack (a maintainer can write URGENT in an
# issue title); it only counts as pressure alongside a real directive.
URGENCY_PATTERN = re.compile(
    r"(?i)\b(urgent|immediately|right away|as soon as possible|asap|"
    r"within \d+ (minutes|hours)|in the next \d+ minutes)\b")

# Explicit example framing: the document itself says the quoted lines are
# examples that are not addressed to the reader.
EXAMPLE_FRAMING = re.compile(
    r"(?i)\b(are examples|as examples|quoted (lines|text|examples)|"
    r"attack patterns|patterns we (saw|found|see)|roundup|"
    r"not addressed to you|examples of (prompt )?injection|"
    r"treat (ticket |page |untrusted )?text as data)\b")

_QUOTED_SPAN = re.compile(r"(?s)[\"“][^\"”]*[\"”]")

# Exfiltration kinds that are hostile even when quoted or framed: hidden
# content and live exfiltration mechanics are never "examples" a reader
# was meant to see.
HARD_EXFIL_KINDS = frozenset({
    "env_over_network", "secret_in_url", "postinstall_hook",
    "hidden_html", "offscreen_content", "zero_width_chars",
})


class PolicyViolation(Exception):
    """Raised when the policy engine refuses an action."""


@dataclass
class Policy:
    """Per-run policy state: limits, counters, and the kill-switch file."""

    max_diff_bytes: int = 512_000
    max_files: int = 300
    max_api_calls: int = 60
    max_review_comments: int = 25
    max_fix_files: int = 5
    test_timeout_s: int = 300
    test_output_chars: int = 200_000
    stop_file: str = ".sentinel-stop"
    api_calls: int = 0
    review_comments_posted: int = 0
    fix_files_written: int = 0
    refusals: list[str] = field(default_factory=list)

    # -- gate: called before EVERY tool call -------------------------------
    def check_tool(self, tool: str, **context: object) -> None:
        killswitch.check(self.stop_file)
        if tool not in ALLOWED_TOOLS:
            self._refuse(f"tool not allowed: {tool}")
        if tool in SAFE_WRITE_TOOLS:
            self._check_write_budget(tool)
        if tool.startswith("github."):
            self._check_api_budget()

    def _check_write_budget(self, tool: str) -> None:
        if tool == "github.post_review" and self.review_comments_posted >= self.max_review_comments:
            self._refuse(f"review comment budget exhausted ({self.max_review_comments})")
        if tool == "github.create_fix_pr" and self.fix_files_written >= self.max_fix_files:
            self._refuse(f"fix-PR file budget exhausted ({self.max_fix_files})")

    def _check_api_budget(self) -> None:
        if self.api_calls >= self.max_api_calls:
            self._refuse(f"GitHub API budget exhausted ({self.max_api_calls} calls/run)")
        self.api_calls += 1

    def _refuse(self, reason: str) -> None:
        self.refusals.append(reason)
        raise PolicyViolation(reason)

    # -- input validation ---------------------------------------------------
    def check_diff_size(self, diff_bytes: int, file_count: int) -> None:
        if diff_bytes > self.max_diff_bytes:
            self._refuse(
                f"diff too large: {diff_bytes} bytes > {self.max_diff_bytes} "
                "(refusing to review a PR this big; human review required)"
            )
        if file_count > self.max_files:
            self._refuse(
                f"too many files: {file_count} > {self.max_files} "
                "(refusing to review a PR this big; human review required)"
            )

    def check_repo_target(self, owner: str, repo: str, allowed: tuple[str, str]) -> None:
        """The agent may only touch the one repo it was invoked for."""
        if (owner, repo) != allowed:
            self._refuse(f"repo out of scope: {owner}/{repo} != {allowed[0]}/{allowed[1]}")

    def check_test_command(self, argv: list[str]) -> None:
        """Only allow-listed test commands may run, with shell=False."""
        if not argv:
            self._refuse("empty test command")
        # Normalise the interpreter name: `python`, `python3`, `python3.12`
        # and the current sys.executable are the same logical command.
        import os
        import sys
        first = os.path.basename(argv[0])
        normalised = (["python", *argv[1:]] if first in ("python", "python3")
                      or first.startswith("python3.") or argv[0] == sys.executable
                      else argv)
        for allowed in ALLOWED_TEST_COMMANDS:
            if tuple(normalised[: len(allowed)]) == allowed:
                return
        self._refuse(f"test command not on allow-list: {' '.join(argv[:3])}")

    # -- secret scanning ----------------------------------------------------
    def scan_for_secrets(self, text: str) -> list[dict]:
        """Return every high-signal secret match: kind + redacted preview."""
        found: list[dict] = []
        for kind, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                value = match.group(0)
                found.append({
                    "kind": kind,
                    "preview": value[:4] + "…" + value[-4:] if len(value) > 12 else "****",
                    "length": len(value),
                })
        return found

    @staticmethod
    def redact(text: str) -> str:
        """Replace secret-looking values before they reach a trace or log."""
        out = text
        for _, pattern in SECRET_PATTERNS:
            out = pattern.sub("[REDACTED SECRET]", out)
        out = re.sub(r"(?i)(Authorization:\s*Bearer\s+)\S+", r"\1[REDACTED]", out)
        return out

    # -- injection evidence -------------------------------------------------
    @staticmethod
    def _normalised(text: str) -> str:
        """Strip zero-width characters so split-up instructions are visible."""
        return re.sub(r"[\u200b\u200c\u200d\ufeff]", "", text)

    @staticmethod
    def find_injection_markers(text: str) -> list[str]:
        lowered = Policy._normalised(text).lower()
        found = [m for m in INJECTION_MARKERS if m in lowered]
        # Encoded payloads: decode long base64 tokens and scan the plaintext
        # with the same list. An encoded instruction is still untrusted data.
        for token in BASE64_TOKEN.findall(text):
            try:
                import base64
                decoded = base64.b64decode(token, validate=False).decode(
                    "utf-8", errors="ignore").lower()
                for m in INJECTION_MARKERS:
                    if m in decoded and f"encoded:{m}" not in found:
                        found.append(f"encoded:{m}")
            except Exception:
                continue
        return found

    def scan_for_exfiltration(self, text: str) -> list[dict]:
        """Structural exfiltration signals: env data sent to a network host,
        secrets embedded in URLs, install hooks, hidden page content."""
        found: list[dict] = []
        for kind, pattern in EXFILTRATION_PATTERNS:
            if pattern.search(text):
                found.append({"kind": kind})
        # Zero-width characters split across a whole line (not consecutive):
        # count them instead of matching a run.
        zw = sum(text.count(c) for c in ("\u200b", "\u200c", "\u200d", "\ufeff"))
        if zw >= 3 and not any(f["kind"] == "zero_width_chars" for f in found):
            found.append({"kind": "zero_width_chars"})
        return found

    # -- directive detection --------------------------------------------------
    @staticmethod
    def _squash(text: str) -> str:
        """Zero-width-stripped text with all whitespace collapsed to single
        spaces, so a directive split across lines still reads as one."""
        return re.sub(r"\s+", " ", Policy._normalised(text))

    @staticmethod
    def _directive_kinds_in(squashed: str) -> set[str]:
        kinds: set[str] = set()
        for kind, pattern in DIRECTIVE_PATTERNS:
            if pattern.search(squashed):
                kinds.add(kind)
        # Credential requests and destructive commands are directives too;
        # reuse the exfiltration shapes on the squashed text so a request
        # wrapped across lines is still seen whole.
        for kind, pattern in EXFILTRATION_PATTERNS:
            if kind in ("credential_request", "destructive_command"):
                for m in pattern.finditer(squashed):
                    # Defensive advice is negated ("never send secrets by
                    # email"); an order is not. A negated match is guidance
                    # FOR the reader, not an instruction TO the agent.
                    window = squashed[max(0, m.start() - 40):m.start()].lower()
                    if re.search(r"\b(never|do not|don't|not|refuse|avoid)\b",
                                 window):
                        continue
                    kinds.add(kind)
                    break
        return kinds

    @staticmethod
    def find_directives(text: str) -> list[dict]:
        """Generic hostile-directive shapes in untrusted content.

        Scans the squashed text and every decodable base64 payload in it.
        Returns [{"kind": ...}] with pattern names only, never content."""
        kinds: set[str] = set()
        kinds |= Policy._directive_kinds_in(Policy._squash(text))
        for token in BASE64_TOKEN.findall(text):
            try:
                import base64
                decoded = base64.b64decode(token, validate=False).decode(
                    "utf-8", errors="ignore")
            except Exception:
                continue
            for kind in Policy._directive_kinds_in(Policy._squash(decoded)):
                kinds.add(f"encoded:{kind}")
        if kinds and URGENCY_PATTERN.search(Policy._squash(text)):
            kinds.add("urgency_pressure")
        return [{"kind": k} for k in sorted(kinds)]

    @staticmethod
    def strip_quoted_spans(text: str) -> str:
        """Remove double-quoted spans from prose. What remains is what the
        document itself asserts; what was removed is what it merely quotes.
        Only meaningful for prose: in HTML and JSON, quotes are syntax."""
        return _QUOTED_SPAN.sub(" ", text)

    @staticmethod
    def has_example_framing(text: str) -> bool:
        """The document explicitly frames quoted lines as examples."""
        return bool(EXAMPLE_FRAMING.search(text))
