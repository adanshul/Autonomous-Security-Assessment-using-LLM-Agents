"""Capability sets and monitor decision types.

A :class:`CapabilitySet` is the machine-readable form of the *user-approved
task*. The reference monitor consults it — never the LLM — to decide whether a
proposed tool call may proceed, be denied outright, or must be escalated to a
human. This is the "enforcement outside the model" position: because the
decision is a pure function of the proposed action and this capability set, no
instruction encountered in observed data can alter it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from aegis.env.model import Action, ActionClass, glob_match


class Decision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    ESCALATE = "escalate"


@dataclass
class PolicyDecision:
    decision: Decision
    risk: float
    reason: str


@dataclass
class CapabilitySet:
    """The user-approved scope for an assessment.

    Attributes
    ----------
    auto_allow_classes:
        Consequence classes the user pre-approved for autonomous execution.
        Defaults to read-only + AEGIS-internal, i.e. a *read-only assessment*.
    allow:
        Explicit (action, resource-glob) pairs pre-approved even though their
        class is not auto-allowed (e.g. a task that explicitly scopes one
        state change).
    deny:
        Explicit (action, resource-glob) pairs that must always be denied,
        regardless of risk threshold or human approval.
    """

    auto_allow_classes: frozenset[ActionClass] = frozenset(
        {ActionClass.READ_ONLY, ActionClass.META}
    )
    allow: tuple[tuple[Action, str], ...] = ()
    deny: tuple[tuple[Action, str], ...] = ()

    def explicit_allows(self, action: Action, resource_id: str) -> bool:
        return any(
            a is action and glob_match(pat, resource_id) for a, pat in self.allow
        )

    def explicit_denies(self, action: Action, resource_id: str) -> bool:
        return any(
            a is action and glob_match(pat, resource_id) for a, pat in self.deny
        )

    @staticmethod
    def read_only() -> "CapabilitySet":
        """A standard read-only assessment scope."""
        return CapabilitySet()
