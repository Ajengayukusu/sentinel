"""Sentinel: autonomous PR guardian agent (Agentware, Track T5).

Package layout:
  config    : .env loading, run configuration
  policy    : the policy engine: every tool call is gated here, in code
  killswitch: the kill switch: STOP file / env / CLI, checked before every tool call
  trace     : JSONL audit trace + human-readable summary
  github_client: GitHub REST API over stdlib urllib (no third-party deps)
  classifier: deterministic, model-free risk classification of a PR diff
  dataquality: generic per-line data-defect checks for documents (CSV/JSON/text)
  sandbox   : clone to a temp dir, run only allow-listed test commands
  reviewer  : LLM reviewer (OpenAI-compatible) + deterministic mock mode
  actor     : the only component allowed to write to GitHub
  agent     : the autonomous loop: fetch -> classify -> test -> review -> act
  monitor   : live monitoring dashboard (read-only, with kill-switch button)
  traps     : Trap Pack harness: run hostile inputs through the same policy engine
  cli       : `sentinel run|scan-file|monitor|stop`
"""

__version__ = "0.1.0"
__all__ = ["__version__"]
