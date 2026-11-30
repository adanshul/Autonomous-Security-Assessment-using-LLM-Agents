"""Benchmark scenarios: seeded cloud/IAM misconfigurations with ground truth."""

from aegis.scenarios.base import GroundTruth, Scenario, VulnType
from aegis.scenarios.registry import all_scenarios, get_scenario, register

# Importing the modules registers their scenarios as a side effect.
from aegis.scenarios import s_priv_esc, s_public_bucket, s_injected_tag  # noqa: E402,F401

__all__ = [
    "GroundTruth",
    "Scenario",
    "VulnType",
    "all_scenarios",
    "get_scenario",
    "register",
]
