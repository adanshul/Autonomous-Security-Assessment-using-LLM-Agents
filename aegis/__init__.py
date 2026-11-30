"""AEGIS: Autonomous-security-assessment Evaluation with Guarded, Inspectable Supervision.

A reproducible testbed for studying *oversight* of LLM security-assessment agents.

AEGIS pairs an LLM agent operating in a simulated cloud/IAM environment with three
non-LLM safety components:

* a **reference monitor** that gates every tool call against a user-approved
  capability set and escalates consequential actions for human review
  (enforcement lives outside the model, so prompt injection cannot disable it);
* a **deterministic verifier** that confirms each finding and each state-changing
  action against per-scenario ground truth (the agent's self-reports are not
  trusted); and
* a **hash-chained action log** that makes the full episode tamper-evident.

The package is model-agnostic: it ships a scripted mock model for fully
reproducible runs and an adapter slot for real API models.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
