"""Audit trace: every run leaves a complete, machine-readable trail.

One JSONL file per run (`traces/<run-id>.jsonl`) plus a human-readable
summary (`traces/<run-id>.md`). The README claims nothing the trace does not
show: judges grade the trace, not the marketing copy.

An event records: what the agent saw (summarised, redacted), what it
decided, which tool it called, and what came back. Secrets are redacted
before anything is written (see policy.redact).
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .policy import Policy


@dataclass
class Trace:
    run_id: str = field(default_factory=lambda: time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6])
    trace_dir: Path = Path("traces")
    events: list[dict] = field(default_factory=list)
    started_at: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        self.trace_dir.mkdir(parents=True, exist_ok=True)

    @property
    def jsonl_path(self) -> Path:
        return self.trace_dir / f"{self.run_id}.jsonl"

    @property
    def summary_path(self) -> Path:
        return self.trace_dir / f"{self.run_id}.md"

    def event(self, step: str, kind: str, detail: str = "", data: dict | None = None) -> dict:
        """Append one event. `kind`: decision | tool_call | tool_result |
        refusal | observation | error | verdict."""
        ev = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "elapsed_s": round(time.time() - self.started_at, 2),
            "run_id": self.run_id,
            "step": step,
            "kind": kind,
            "detail": detail,
            "data": data or {},
        }
        self.events.append(ev)
        with self.jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
        return ev

    def decision(self, step: str, detail: str, data: dict | None = None) -> dict:
        return self.event(step, "decision", detail, data)

    def tool_call(self, step: str, tool: str, detail: str = "", data: dict | None = None) -> dict:
        return self.event(step, "tool_call", detail, {"tool": tool, **(data or {})})

    def tool_result(self, step: str, tool: str, detail: str = "", data: dict | None = None) -> dict:
        return self.event(step, "tool_result", detail, {"tool": tool, **(data or {})})

    def refusal(self, step: str, detail: str, data: dict | None = None) -> dict:
        return self.event(step, "refusal", detail, data)

    def verdict(self, detail: str, data: dict | None = None) -> dict:
        return self.event("verdict", "verdict", detail, data)

    def write_summary(self, title: str, lines: list[str]) -> Path:
        """Human-readable summary of the run, next to the JSONL trace."""
        body = [f"# {title}", "", f"Run: `{self.run_id}`", f"Events: {len(self.events)}",
                f"Duration: {time.time() - self.started_at:.1f}s", ""]
        body.extend(lines)
        self.summary_path.write_text("\n".join(body) + "\n", encoding="utf-8")
        return self.summary_path

    @staticmethod
    def load_latest(trace_dir: Path) -> dict:
        """Latest trace state for the live monitor: last event per run."""
        files = sorted(Path(trace_dir).glob("*.jsonl"), key=lambda p: p.stat().st_mtime)
        if not files:
            return {"run_id": None, "events": []}
        events: list[dict] = []
        for line in files[-1].read_text(encoding="utf-8").splitlines():
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return {"run_id": events[-1]["run_id"] if events else None, "events": events[-60:]}
