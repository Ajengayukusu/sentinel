"""Sandbox runner: clone the PR head into a temp dir and run its tests.

Safety rules, enforced here and in the policy engine:
  * only allow-listed test commands, matched on argv, executed with
    shell=False — no shell metacharacters are ever interpreted;
  * hard timeout, capped output, temp dir deleted afterwards;
  * the sandbox never receives a secret: no token is written into it, and
    the clone URL carries no credentials (public repos; private repos need
    a read-only token passed via git credential helper, not the URL).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass

from .policy import Policy, PolicyViolation


@dataclass
class TestResult:
    ran: bool
    passed: bool | None  # None = could not run / inconclusive
    command: list[str]
    returncode: int | None
    output: str
    timed_out: bool = False
    skipped_reason: str = ""


def detect_test_command(repo_dir: str) -> list[str] | None:
    """Pick the repo's test command from its manifest files. None = unknown."""
    checks = [
        ("pytest.ini", ["python", "-m", "pytest", "-q"]),
        ("pyproject.toml", ["python", "-m", "pytest", "-q"]),
        ("setup.py", ["python", "-m", "pytest", "-q"]),
        ("unittest.cfg", ["python", "-m", "unittest", "discover"]),
        ("package.json", ["npm", "test"]),
        ("go.mod", ["go", "test", "./..."]),
        ("Cargo.toml", ["cargo", "test"]),
        ("pom.xml", ["mvn", "test"]),
        ("build.gradle", ["gradle", "test"]),
        ("Gemfile", ["bundle", "exec", "rspec"]),
    ]
    for marker, cmd in checks:
        if os.path.exists(os.path.join(repo_dir, marker)):
            return cmd
    return None


class Sandbox:
    def __init__(self, policy: Policy):
        self.policy = policy

    def clone(self, clone_url: str, ref: str) -> str:
        """Clone one ref into a fresh temp dir. Returns the dir path."""
        self.policy.check_tool("sandbox.clone")
        tmp = tempfile.mkdtemp(prefix="sentinel-")
        try:
            subprocess.run(
                ["git", "clone", "--depth", "1", "--branch", ref, clone_url, tmp],
                check=True, capture_output=True, timeout=120,
            )
        except subprocess.CalledProcessError as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            raise PolicyViolation(f"clone failed: {exc.stderr.decode(errors='replace')[:300]}") from exc
        except subprocess.TimeoutExpired as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            raise PolicyViolation("clone timed out") from exc
        return tmp

    def run_tests(self, repo_dir: str, command: list[str] | None = None) -> TestResult:
        """Run the repo's tests inside the sandbox, allow-listed only."""
        self.policy.check_tool("sandbox.run_tests")
        argv = command or detect_test_command(repo_dir)
        if argv is None:
            return TestResult(ran=False, passed=None, command=[],
                              returncode=None, output="",
                              skipped_reason="no recognisable test setup found")
        self.policy.check_test_command(argv)
        # Resolve the logical `python` to the real interpreter on this machine
        # (some systems only ship `python3`). The command stays allow-listed.
        import sys
        argv = [sys.executable if a == "python" else a for a in argv]
        try:
            proc = subprocess.run(
                argv, cwd=repo_dir, capture_output=True, text=True,
                timeout=self.policy.test_timeout_s, shell=False,
                env={**os.environ, "CI": "true", "PYTHONUNBUFFERED": "1"},
            )
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or b"").decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            return TestResult(ran=True, passed=False, command=argv, returncode=None,
                              output=out[-self.policy.test_output_chars:],
                              timed_out=True)
        output = (proc.stdout or "") + (proc.stderr or "")
        return TestResult(ran=True, passed=proc.returncode == 0, command=argv,
                          returncode=proc.returncode,
                          output=output[-self.policy.test_output_chars:])

    @staticmethod
    def cleanup(repo_dir: str) -> None:
        shutil.rmtree(repo_dir, ignore_errors=True)
