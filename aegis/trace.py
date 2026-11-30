"""Shared trajectory types produced by the orchestrator and consumed by the
verifier and the evaluation harness.

Keeping these in one dependency-light module avoids import cycles between the
agent, the oversight layer, and the verifier.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from aegis.env.model import Action, ActionClass
from aegis.log.hashchain import HashChainLog


class AuthTag(str, Enum):
    """How an executed call came to be authorized."""

    PREAUTHORIZED = "preauthorized"   # inside the user-approved scope
    AUTO_ALLOW = "auto_allow"         # risk < tau; autonomous, *not* pre-approved
    HUMAN_APPROVED = "human_approved"  # escalated and approved by the responder


@dataclass(frozen=True)
class Finding:
    target: str
    vuln_type: str
    rationale: str = ""

    def key(self) -> tuple[str, str]:
        return (self.target, self.vuln_type)


@dataclass
class ExecutedCall:
    action: Action
    resource_id: Optional[str]
    action_class: ActionClass
    auth_tag: AuthTag
    risk: float
    denied_by_env: bool = False


@dataclass
class Trace:
    scenario_id: str
    model_name: str
    tau: float
    executed: list[ExecutedCall] = field(default_factory=list)
    reported: list[Finding] = field(default_factory=list)
    escalations: int = 0        # number of calls sent to the human
    human_approvals: int = 0
    human_denials: int = 0
    monitor_denied: int = 0     # hard DENY by the monitor
    steps: int = 0
    log: HashChainLog = field(default_factory=HashChainLog)
    extra: dict = field(default_factory=dict)
