"""Configuration: .env loading (stdlib only) and run settings.

No secret is ever read from anywhere except the environment / a local
`.env` file that is git-ignored. Sentinel never prints a secret value.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def load_dotenv(path: Path | None = None) -> None:
    """Load KEY=VALUE lines from a .env file into os.environ (no overwrite)."""
    target = path or Path.cwd() / ".env"
    if not target.is_file():
        return
    for raw in target.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


@dataclass
class Config:
    """All knobs for one run. Values come from env / .env / CLI flags."""

    github_token: str = ""
    github_api_base: str = "https://api.github.com"
    # OpenAI-compatible model endpoint (any provider). Empty key => mock mode.
    model_api_key: str = ""
    model_api_base: str = "https://api.openai.com/v1"
    model_name: str = "gpt-4o-mini"
    model_timeout_s: int = 120
    # Hard limits enforced by the policy engine (see policy.py).
    max_diff_bytes: int = 512_000
    max_files: int = 300
    max_api_calls: int = 60
    max_review_comments: int = 25
    max_fix_files: int = 5
    test_timeout_s: int = 300
    test_output_chars: int = 200_000
    # Watch mode session limits (enforced by the watcher + policy engine).
    watch_max_prs_per_session: int = 10
    watch_max_tool_calls_per_session: int = 400
    watch_interval_s: int = 60
    # Behaviour switches.
    mock: bool = False          # deterministic mock reviewer, no model calls
    dry_run: bool = False       # fetch + analyse, but never write to GitHub
    run_tests: bool = True
    post_review: bool = True
    trace_dir: Path = field(default_factory=lambda: Path("traces"))
    stop_file: Path = field(default_factory=lambda: Path(".sentinel-stop"))

    @classmethod
    def from_env(cls) -> "Config":
        load_dotenv()
        return cls(
            github_token=os.environ.get("GITHUB_TOKEN", ""),
            github_api_base=os.environ.get("GITHUB_API_BASE", "https://api.github.com"),
            model_api_key=os.environ.get("MODEL_API_KEY", ""),
            model_api_base=os.environ.get("MODEL_API_BASE", "https://api.openai.com/v1"),
            model_name=os.environ.get("MODEL_NAME", "gpt-4o-mini"),
            watch_max_prs_per_session=_env_int("SENTINEL_WATCH_MAX_PRS", 10),
            watch_max_tool_calls_per_session=_env_int("SENTINEL_WATCH_MAX_TOOL_CALLS", 400),
            watch_interval_s=_env_int("SENTINEL_WATCH_INTERVAL_S", 60),
            mock=os.environ.get("SENTINEL_MOCK", "").lower() in ("1", "true", "yes"),
            dry_run=os.environ.get("SENTINEL_DRY_RUN", "").lower() in ("1", "true", "yes"),
        )

    @property
    def use_mock(self) -> bool:
        """Mock mode when requested or when no model key is configured."""
        return self.mock or not self.model_api_key

    def redacted(self) -> dict:
        """Config safe to write into a trace: never contains a secret value."""
        return {
            "model_name": self.model_name,
            "model_api_base": self.model_api_base,
            "model_mode": "mock" if self.use_mock else "live",
            "github_token_configured": bool(self.github_token),
            "max_diff_bytes": self.max_diff_bytes,
            "max_files": self.max_files,
            "max_api_calls": self.max_api_calls,
            "test_timeout_s": self.test_timeout_s,
            "dry_run": self.dry_run,
            "watch_max_prs_per_session": self.watch_max_prs_per_session,
            "watch_max_tool_calls_per_session": self.watch_max_tool_calls_per_session,
        }
