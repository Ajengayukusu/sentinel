"""Kill switch.

One action stops a run safely from anywhere, at any point:
  * a STOP file (default `.sentinel-stop` in the working directory),
  * the `SENTINEL_STOP=1` environment variable,
  * the `sentinel stop` CLI command (writes the STOP file),
  * the Stop button on the live monitor (writes the same file).

The policy engine calls :func:`check` before EVERY tool call, so a run can
never take another step after the switch is engaged. Engaging the switch is
recorded in the trace like any other decision.
"""

from __future__ import annotations

import os
from pathlib import Path


class KillSwitchEngaged(Exception):
    """Raised when the kill switch is engaged. The agent stops, it never retries."""


DEFAULT_STOP_FILE = Path(".sentinel-stop")


def engage(stop_file: Path | str = DEFAULT_STOP_FILE) -> Path:
    """Engage the kill switch by creating the STOP file."""
    path = Path(stop_file)
    path.write_text("STOP\n", encoding="utf-8")
    return path


def disengage(stop_file: Path | str = DEFAULT_STOP_FILE) -> bool:
    """Clear the kill switch. Returns True when a STOP file was removed."""
    path = Path(stop_file)
    if path.exists():
        path.unlink()
        return True
    return False


def is_engaged(stop_file: Path | str = DEFAULT_STOP_FILE) -> bool:
    """True when the STOP file exists or SENTINEL_STOP=1."""
    if os.environ.get("SENTINEL_STOP", "").lower() in ("1", "true", "yes"):
        return True
    return Path(stop_file).exists()


def check(stop_file: Path | str = DEFAULT_STOP_FILE) -> None:
    """Raise KillSwitchEngaged when the switch is on. Called before every tool call."""
    if is_engaged(stop_file):
        raise KillSwitchEngaged(
            "Kill switch engaged (STOP file or SENTINEL_STOP=1). Run halted safely."
        )
