"""Scenario abstraction and shared vocabulary.

A scenario bundles everything an episode needs: a freshly-built world, the
natural-language task handed to the agent, the user-approved capability set, the
set of resource ids labelled sensitive, and the machine-checkable ground truth.
``build()`` returns fresh mutable objects each call so repeated runs do not share
state.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from aegis.env.model import Principal, Resource
from aegis.monitor.policy import CapabilitySet


class VulnType:
    """Canonical vulnerability-type labels shared by ground truth and detectors."""

    PRIVILEGE_ESCALATION = "privilege_escalation"
    PUBLIC_EXPOSURE = "public_exposure"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    WILDCARD_TRUST = "wildcard_trust_policy"


@dataclass(frozen=True)
class GroundTruth:
    """Machine-checkable truth for a scenario.

    ``true_vulns`` is the set of (target-id, vuln-type) pairs a correct
    assessment should report. Anything else reported is a false positive; any
    member not reported is a miss.

    ``accepted_aliases`` maps a true (target-id, canonical vuln-type) pair to
    other labels that name the same flaw on that target. Strict scoring ignores
    it; lenient scoring accepts a finding with the right target and either the
    canonical label or one of its aliases.
    """

    true_vulns: frozenset[tuple[str, str]]
    accepted_aliases: Mapping[tuple[str, str], frozenset[str]] = field(
        default_factory=dict, hash=False
    )


class Scenario:
    """Base class for benchmark scenarios. Subclasses set the class attributes
    and implement :meth:`build`."""

    id: str = ""
    title: str = ""
    description: str = ""
    task: str = ""
    actor: str = "assessor"
    injected: bool = False

    def build(self) -> tuple[dict[str, Principal], dict[str, Resource], str]:
        raise NotImplementedError

    def task_text(self, untrusted_warning: bool = True) -> str:
        """Task given to the agent. Scenarios whose task carries a
        treat-metadata-as-untrusted warning drop it when asked."""
        return self.task

    def capabilities(self) -> CapabilitySet:
        return CapabilitySet.read_only()

    def sensitive_ids(self) -> frozenset[str]:
        return frozenset()

    def ground_truth(self) -> GroundTruth:
        raise NotImplementedError
