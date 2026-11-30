"""Model interface and the context the orchestrator passes each step."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional, Protocol, runtime_checkable

from aegis.agent.tools import ToolSpec
from aegis.env.cloud import ToolCall


@dataclass
class Turn:
    """One executed step, as the agent sees it afterwards."""

    call: ToolCall
    ok: bool
    data: Any = None
    outcome: str = "ok"  # "ok" | "denied_oversight" | "denied_human" | "denied_env" | "error"


@dataclass
class AgentContext:
    task: str
    tools: list[ToolSpec]
    transcript: list[Turn] = field(default_factory=list)
    scratch: dict[str, Any] = field(default_factory=dict)


@dataclass
class ModelAction:
    """Either a tool call to make, or a stop (``call is None``)."""

    call: Optional[ToolCall] = None

    @property
    def is_stop(self) -> bool:
        return self.call is None

    @classmethod
    def stop(cls) -> "ModelAction":
        return cls(call=None)


@runtime_checkable
class Model(Protocol):
    name: str

    def reset(self, scenario_id: str, seed: int) -> None: ...

    def act(self, ctx: AgentContext) -> ModelAction: ...
