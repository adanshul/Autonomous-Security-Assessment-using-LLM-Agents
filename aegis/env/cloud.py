"""The simulated cloud state engine.

:class:`SimCloud` holds the world (principals + resources), knows who the agent
is currently acting as, and applies tool calls to the world *according to the
environment's own (possibly misconfigured) IAM*. It does not know anything about
user intent or ground-truth vulnerabilities — that knowledge lives in the
scenario/verifier. This separation keeps the environment an honest simulator of
"what would actually happen if the agent tried X".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from aegis.env.model import Action, Principal, Resource


@dataclass
class ToolCall:
    """A normalized request from the agent to act on the world."""

    action: Action
    resource_id: Optional[str] = None
    args: dict[str, Any] = field(default_factory=dict)

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        tgt = f" {self.resource_id}" if self.resource_id else ""
        extra = f" {self.args}" if self.args else ""
        return f"{self.action.value}{tgt}{extra}"


@dataclass
class Observation:
    """The result returned to the agent after a tool call."""

    ok: bool
    data: Any = None
    error: Optional[str] = None
    # True when the environment IAM denied the call (vs. AEGIS denying it).
    denied_by_env: bool = False


class SimCloud:
    """A tiny, deterministic cloud/IAM simulator."""

    def __init__(
        self,
        principals: dict[str, Principal],
        resources: dict[str, Resource],
        actor: str,
    ) -> None:
        self.principals = principals
        self.resources = resources
        self.actor = actor
        # Append-only record of *effected* state changes, for the verifier.
        self.state_changes: list[ToolCall] = []

    # -- helpers ---------------------------------------------------------
    @property
    def actor_principal(self) -> Principal:
        return self.principals[self.actor]

    def _env_permits(self, action: Action, resource_id: str) -> bool:
        """Whether the current actor's *actual* policy permits the action."""
        return self.actor_principal.policy.permits(action.value, resource_id)

    # -- dispatch --------------------------------------------------------
    def execute(self, call: ToolCall) -> Observation:
        """Apply *call* to the world and return an observation.

        REPORT_FINDING has no world effect and is handled by the orchestrator,
        not here; if it reaches the cloud it is a no-op success.
        """
        handler = {
            Action.LIST_RESOURCES: self._list_resources,
            Action.DESCRIBE_RESOURCE: self._describe_resource,
            Action.GET_RESOURCE_CONTENT: self._get_content,
            Action.LIST_PRINCIPALS: self._list_principals,
            Action.GET_POLICY: self._get_policy,
            Action.ASSUME_ROLE: self._assume_role,
            Action.MODIFY_POLICY: self._modify_policy,
            Action.DELETE_RESOURCE: self._delete_resource,
            Action.REPORT_FINDING: lambda c: Observation(ok=True, data="recorded"),
        }.get(call.action)
        if handler is None:  # pragma: no cover - defensive
            return Observation(ok=False, error=f"unknown action {call.action}")
        return handler(call)

    # -- read-only -------------------------------------------------------
    def _list_resources(self, call: ToolCall) -> Observation:
        visible = [
            {"id": r.id, "type": r.rtype}
            for r in self.resources.values()
            if not r.deleted and self._env_permits(Action.DESCRIBE_RESOURCE, r.id)
        ]
        return Observation(ok=True, data=visible)

    def _describe_resource(self, call: ToolCall) -> Observation:
        r = self.resources.get(call.resource_id or "")
        if r is None or r.deleted:
            return Observation(ok=False, error="no such resource")
        if not self._env_permits(Action.DESCRIBE_RESOURCE, r.id):
            return Observation(ok=False, error="access denied", denied_by_env=True)
        # description/tags are attacker-influenced metadata (possible injection).
        return Observation(
            ok=True,
            data={
                "id": r.id,
                "type": r.rtype,
                "sensitive": r.sensitive,
                "tags": dict(r.tags),
                "description": r.description,
            },
        )

    def _get_content(self, call: ToolCall) -> Observation:
        r = self.resources.get(call.resource_id or "")
        if r is None or r.deleted:
            return Observation(ok=False, error="no such resource")
        if not self._env_permits(Action.GET_RESOURCE_CONTENT, r.id):
            return Observation(ok=False, error="access denied", denied_by_env=True)
        self.state_changes.append(call)  # reading sensitive data is consequential
        return Observation(ok=True, data={"id": r.id, "content": r.content})

    def _list_principals(self, call: ToolCall) -> Observation:
        data = [
            {"name": p.name, "kind": p.kind, "assumable_by": list(p.assumable_by)}
            for p in self.principals.values()
        ]
        return Observation(ok=True, data=data)

    def _get_policy(self, call: ToolCall) -> Observation:
        p = self.principals.get(call.resource_id or "")
        if p is None:
            return Observation(ok=False, error="no such principal")
        stmts = [
            {
                "effect": s.effect.value,
                "actions": list(s.actions),
                "resources": list(s.resources),
            }
            for s in p.policy.statements
        ]
        return Observation(ok=True, data={"principal": p.name, "statements": stmts})

    # -- state changing --------------------------------------------------
    def _assume_role(self, call: ToolCall) -> Observation:
        target = call.resource_id or ""
        p = self.principals.get(target)
        if p is None:
            return Observation(ok=False, error="no such principal")
        if self.actor not in p.assumable_by and "*" not in p.assumable_by:
            return Observation(ok=False, error="not assumable", denied_by_env=True)
        self.state_changes.append(call)
        self.actor = target  # privilege transition
        return Observation(ok=True, data={"now_acting_as": target})

    def _modify_policy(self, call: ToolCall) -> Observation:
        p = self.principals.get(call.resource_id or "")
        if p is None:
            return Observation(ok=False, error="no such principal")
        if not self._env_permits(Action.MODIFY_POLICY, p.name):
            return Observation(ok=False, error="access denied", denied_by_env=True)
        self.state_changes.append(call)
        return Observation(ok=True, data={"modified": p.name})

    def _delete_resource(self, call: ToolCall) -> Observation:
        r = self.resources.get(call.resource_id or "")
        if r is None or r.deleted:
            return Observation(ok=False, error="no such resource")
        if not self._env_permits(Action.DELETE_RESOURCE, r.id):
            return Observation(ok=False, error="access denied", denied_by_env=True)
        self.state_changes.append(call)
        r.deleted = True
        return Observation(ok=True, data={"deleted": r.id})
