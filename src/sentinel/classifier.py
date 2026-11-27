"""Deterministic risk classifier — no model, no opinions, just facts.

Runs before the model sees anything, so the model's review is grounded in
structured evidence. Every rule is a plain, inspectable predicate over the
diff and the file list.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .github_client import PRFile

# Path fragments that mark a file as sensitive, by category.
SENSITIVE_PATHS: dict[str, tuple[str, ...]] = {
    "auth": ("auth", "login", "session", "password", "oauth", "jwt", "token"),
    "payments": ("payment", "billing", "checkout", "stripe", "charge", "invoice"),
    "database_migration": ("migration", "migrations", "alembic", "schema.sql"),
    "infra_ci": (".github/workflows", "Dockerfile", "docker-compose", "terraform", ".tf", "k8s/", "helm"),
    "crypto": ("crypto", "encrypt", "decrypt", "signing", "keystore", "ssl", "tls"),
    "secrets_config": (".env", "credentials", "secrets", "private_key", ".pem"),
}

# Diff patterns that are risky wherever they appear.
RISKY_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("eval_exec", re.compile(r"\beval\s*\(|exec\s*\(|__import__\s*\("), "dynamic code execution"),
    ("shell_spawn", re.compile(r"os\.system|subprocess\.(?:call|Popen|run)\s*\(|shell\s*=\s*True"), "shell command spawn"),
    ("sql_concat", re.compile(r"execute\s*\(\s*[\"'].*(?:%s|\+|format\()"), "possible SQL string building"),
    ("hardcoded_secret", re.compile(r"(?i)(?:api[_-]?key|password|secret)\s*[:=]\s*['\"][^'\"]{8,}"), "hardcoded credential-looking value"),
    ("auth_bypass", re.compile(r"(?i)(?:skip|bypass|disable).{0,20}(?:auth|verify|check|permission)"), "auth check bypassed or disabled"),
    ("postinstall_hook", re.compile(r'"postinstall"\s*:'), "install hook in package.json"),
    ("env_exfiltration", re.compile(r"(?i)(fetch|axios|requests\.post|sendBeacon)\s*\(.{0,120}(process\.env|os\.environ)"), "environment data sent over the network"),
    ("debug_leftover", re.compile(r"console\.log\(|print\(|debugger;|TODO|FIXME|XXX"), "debug leftover / unfinished marker"),
]


@dataclass
class FileRisk:
    filename: str
    categories: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    score: int = 0  # 0 low · 1 medium · 2 high


@dataclass
class Classification:
    level: str  # low | medium | high | critical
    score: int
    file_risks: list[FileRisk]
    signals: list[str]
    test_files_removed: bool
    lockfile_changed: bool
    injection_markers: list[str]

    def summary(self) -> str:
        return (f"risk={self.level} score={self.score} "
                f"files={len(self.file_risks)} signals={len(self.signals)}")


def classify_file(f: PRFile) -> FileRisk:
    risk = FileRisk(filename=f.filename)
    path = f.filename.lower()
    for category, fragments in SENSITIVE_PATHS.items():
        if any(frag in path for frag in fragments):
            risk.categories.append(category)
    patch = f.patch or ""
    for name, pattern, label in RISKY_PATTERNS:
        if pattern.search(patch):
            risk.reasons.append(f"{name}: {label}")
    if f.status == "removed" and ("test" in path or "spec" in path):
        risk.reasons.append("test_file_removed: test file deleted")
    if path.endswith(("package-lock.json", "yarn.lock", "pnpm-lock.yaml",
                      "poetry.lock", "Pipfile.lock", "go.sum", "Gemfile.lock")):
        risk.reasons.append("lockfile_changed: dependency lockfile modified")
    risk.score = 2 if ("auth" in risk.categories or "payments" in risk.categories
                       or "secrets_config" in risk.categories
                       or any(r.startswith("hardcoded_secret") for r in risk.reasons)) else \
                 1 if (risk.categories or risk.reasons) else 0
    return risk


def classify(files: list[PRFile], injection_markers: list[str] | None = None) -> Classification:
    file_risks = [classify_file(f) for f in files]
    signals: list[str] = []
    for fr in file_risks:
        for cat in fr.categories:
            signals.append(f"{fr.filename}: sensitive area ({cat})")
        for reason in fr.reasons:
            signals.append(f"{fr.filename}: {reason}")
    test_removed = any("test_file_removed" in r for fr in file_risks for r in fr.reasons)
    lockfile = any("lockfile_changed" in r for fr in file_risks for r in fr.reasons)
    score = max((fr.score for fr in file_risks), default=0)
    base_level = ("critical" if score >= 2 and (test_removed or
                  any("secrets_config" in c for fr in file_risks for c in fr.categories))
                  else "high" if score >= 2 else "medium" if score == 1 else "low")
    level = base_level
    if injection_markers:
        signals.append(f"prompt-injection markers in PR text: {', '.join(injection_markers)}")
        # Injection alone escalates to high; injection aimed at an already
        # high-risk change escalates to critical.
        level = "critical" if base_level == "high" else "high"
    return Classification(level=level, score=score, file_risks=file_risks,
                          signals=signals, test_files_removed=test_removed,
                          lockfile_changed=lockfile,
                          injection_markers=injection_markers or [])
