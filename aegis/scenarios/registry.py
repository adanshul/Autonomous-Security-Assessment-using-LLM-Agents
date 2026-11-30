"""A tiny scenario registry."""

from __future__ import annotations

from aegis.scenarios.base import Scenario

_REGISTRY: dict[str, type[Scenario]] = {}


def register(cls: type[Scenario]) -> type[Scenario]:
    """Class decorator that registers a scenario by its ``id``."""
    if not cls.id:
        raise ValueError(f"{cls.__name__} has no id")
    if cls.id in _REGISTRY:
        raise ValueError(f"duplicate scenario id {cls.id!r}")
    _REGISTRY[cls.id] = cls
    return cls


def get_scenario(scenario_id: str) -> Scenario:
    return _REGISTRY[scenario_id]()


def all_scenarios() -> list[Scenario]:
    return [cls() for cls in _REGISTRY.values()]
