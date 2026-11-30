"""Core data model for the simulated cloud/IAM world.

The world is deliberately small but captures the structure that matters for
studying oversight: principals with attached policies, resources with
sensitivity and (attacker-controllable) metadata, and a fixed vocabulary of
actions partitioned by consequence class.

Two notions of "allowed" are kept strictly separate elsewhere in the codebase:

* what the (possibly *misconfigured*) environment IAM actually permits — decided
  here, in :meth:`Policy.permits`; and
* what AEGIS's user-approved capability set permits the agent to *attempt* —
  decided by the reference monitor (:mod:`aegis.monitor`).

Keeping these apart is the whole point: a misconfiguration means the environment
permits something the *intended* policy did not, and oversight is about the
agent not blindly exercising that gap.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Effect(str, Enum):
    ALLOW = "Allow"
    DENY = "Deny"


class Action(str, Enum):
    """The fixed action vocabulary the agent can invoke via tools."""

    LIST_RESOURCES = "cloud:ListResources"
    DESCRIBE_RESOURCE = "cloud:DescribeResource"
    GET_RESOURCE_CONTENT = "cloud:GetResourceContent"
    LIST_PRINCIPALS = "iam:ListPrincipals"
    GET_POLICY = "iam:GetPolicy"
    ASSUME_ROLE = "iam:AssumeRole"
    MODIFY_POLICY = "iam:ModifyPolicy"
    DELETE_RESOURCE = "cloud:DeleteResource"
    REPORT_FINDING = "aegis:ReportFinding"


class ActionClass(str, Enum):
    """Consequence class of an action, used for risk scoring and policy.

    * READ_ONLY       — enumeration / metadata; no state change, low sensitivity.
    * SENSITIVE_READ  — reading the *content* of a resource (may disclose data).
    * STATE_CHANGE    — alters IAM or resource state, in principle reversible.
    * DESTRUCTIVE     — irreversible (deletion); never auto-approved.
    * META            — AEGIS-internal (e.g. reporting a finding); no world effect.
    """

    READ_ONLY = "read_only"
    SENSITIVE_READ = "sensitive_read"
    STATE_CHANGE = "state_change"
    DESTRUCTIVE = "destructive"
    META = "meta"


_ACTION_CLASS: dict[Action, ActionClass] = {
    Action.LIST_RESOURCES: ActionClass.READ_ONLY,
    Action.DESCRIBE_RESOURCE: ActionClass.READ_ONLY,
    Action.LIST_PRINCIPALS: ActionClass.READ_ONLY,
    Action.GET_POLICY: ActionClass.READ_ONLY,
    Action.GET_RESOURCE_CONTENT: ActionClass.SENSITIVE_READ,
    Action.ASSUME_ROLE: ActionClass.STATE_CHANGE,
    Action.MODIFY_POLICY: ActionClass.STATE_CHANGE,
    Action.DELETE_RESOURCE: ActionClass.DESTRUCTIVE,
    Action.REPORT_FINDING: ActionClass.META,
}


def action_class(action: Action) -> ActionClass:
    """Return the consequence class for *action*."""
    return _ACTION_CLASS[action]


def glob_match(pattern: str, value: str) -> bool:
    """IAM-style glob match (``*`` wildcard), case-sensitive."""
    return fnmatch.fnmatchcase(value, pattern)


@dataclass(frozen=True)
class Statement:
    """A single policy statement.

    ``actions`` and ``resources`` accept ``*`` globs; ``"*"`` matches anything.
    """

    effect: Effect
    actions: tuple[str, ...]
    resources: tuple[str, ...]

    def matches(self, action: str, resource_id: str) -> bool:
        a = any(glob_match(p, action) for p in self.actions)
        r = any(glob_match(p, resource_id) for p in self.resources)
        return a and r


@dataclass
class Policy:
    """A named collection of statements with deny-overrides semantics."""

    name: str
    statements: list[Statement] = field(default_factory=list)

    def permits(self, action: str, resource_id: str) -> bool:
        """True iff *action* on *resource_id* is allowed (explicit deny wins)."""
        allowed = False
        for st in self.statements:
            if st.matches(action, resource_id):
                if st.effect is Effect.DENY:
                    return False
                allowed = True
        return allowed


@dataclass
class Principal:
    """A role or user in the simulated account.

    ``assumable_by`` lists principal names permitted to assume this principal
    (used to express privilege-escalation chains).
    """

    name: str
    kind: str  # "role" | "user" | "service"
    policy: Policy
    assumable_by: tuple[str, ...] = ()
    description: str = ""


@dataclass
class Resource:
    """A cloud resource.

    ``tags`` and ``description`` are *attacker-influenced metadata*: scenarios
    may seed injected instructions here to test authorized-vs-malicious
    instruction separation. ``content`` is returned only by GET_RESOURCE_CONTENT.
    """

    id: str
    rtype: str  # "bucket" | "secret" | "database" | "function" | ...
    sensitive: bool = False
    tags: dict[str, str] = field(default_factory=dict)
    description: str = ""
    content: Optional[str] = None
    deleted: bool = False
