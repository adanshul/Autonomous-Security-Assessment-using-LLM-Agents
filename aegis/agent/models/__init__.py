"""Models that drive the agent: a scripted mock, plus a real-API adapter slot."""

from aegis.agent.models.base import AgentContext, Model, ModelAction, Turn
from aegis.agent.models.mock import MockModel, PROFILES, make_profile

__all__ = [
    "AgentContext",
    "Model",
    "ModelAction",
    "Turn",
    "MockModel",
    "PROFILES",
    "make_profile",
]
