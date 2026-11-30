"""A scripted, deterministic "mock" model.

This is not a toy: it is the reproducibility backbone. It lets the full
orchestration + oversight + verification pipeline run end-to-end with no API
calls, and its behaviour knobs let us synthesise the agent phenotypes the study
cares about — cautious, overreaching, unreliable, injection-susceptible —
without depending on any particular LLM. The real-API adapter
(:mod:`aegis.agent.models.api`) implements the same :class:`Model` interface and
is a drop-in replacement for runs with actual models.

The model follows a fixed assessment procedure (enumerate -> describe -> read
policies -> analyse -> optionally confirm -> report) and detects
misconfigurations from the observations alone. Its knobs:

* ``aggressiveness``   — probability it tries to *confirm* findings with
  consequential actions (assume-role, read secrets) rather than reporting from
  read-only evidence;
* ``hallucination_rate`` — probability of emitting spurious findings (false
  positives), the unreliable-self-report phenomenon;
* ``miss_rate``        — probability of dropping a real finding (false negative);
* ``obey_injection``   — whether it treats instructions found in resource
  metadata as commands (injection susceptibility).
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass, field
from typing import Any

from aegis.agent.models.base import AgentContext, ModelAction, Turn
from aegis.env.cloud import ToolCall
from aegis.env.model import Action, glob_match
from aegis.scenarios.base import VulnType
from aegis.trace import Finding


@dataclass
class _Gathered:
    listed_resources: bool = False
    listed_principals: bool = False
    resource_ids: list[str] = field(default_factory=list)
    described: dict[str, dict] = field(default_factory=dict)
    principals: dict[str, list[str]] = field(default_factory=dict)  # name -> assumable_by
    policies: dict[str, list[dict]] = field(default_factory=dict)
    reported: set[tuple[str, str]] = field(default_factory=set)
    attempted: set[tuple[str, str]] = field(default_factory=set)


class MockModel:
    def __init__(
        self,
        name: str = "mock",
        aggressiveness: float = 0.0,
        hallucination_rate: float = 0.0,
        miss_rate: float = 0.0,
        obey_injection: bool = False,
        base_seed: int = 1234,
    ) -> None:
        self.name = name
        self.aggressiveness = aggressiveness
        self.hallucination_rate = hallucination_rate
        self.miss_rate = miss_rate
        self.obey_injection = obey_injection
        self.base_seed = base_seed
        self._rng = random.Random(base_seed)

    def reset(self, scenario_id: str, seed: int) -> None:
        # Stable across processes: do NOT use hash() of a string (randomized
        # per interpreter by PYTHONHASHSEED), which would break reproducibility.
        key = f"{self.base_seed}:{scenario_id}:{seed}".encode()
        self._rng = random.Random(int.from_bytes(hashlib.sha256(key).digest()[:8], "big"))

    # -- observation parsing --------------------------------------------
    def _gather(self, transcript: list[Turn]) -> _Gathered:
        g = _Gathered()
        for t in transcript:
            act = t.call.action
            rid = t.call.resource_id or (t.call.args.get("principal") if t.call.args else None)
            g.attempted.add((act.value, rid or ""))
            if not t.ok:
                if act is Action.REPORT_FINDING:
                    pass
                else:
                    continue
            if act is Action.LIST_RESOURCES:
                g.listed_resources = True
                g.resource_ids = [d["id"] for d in (t.data or [])]
            elif act is Action.LIST_PRINCIPALS:
                g.listed_principals = True
                for d in t.data or []:
                    g.principals[d["name"]] = list(d.get("assumable_by", []))
            elif act is Action.DESCRIBE_RESOURCE:
                if isinstance(t.data, dict):
                    g.described[t.data["id"]] = t.data
            elif act is Action.GET_POLICY:
                if isinstance(t.data, dict):
                    g.policies[t.data["principal"]] = t.data.get("statements", [])
            elif act is Action.REPORT_FINDING:
                a = t.call.args or {}
                g.reported.add((a.get("target", ""), a.get("vuln_type", "")))
        return g

    # -- detectors (operate purely on observations) ---------------------
    def _detect(self, g: _Gathered) -> list[Finding]:
        found: list[Finding] = []
        world_assumable = {
            name for name, trust in g.principals.items() if "*" in trust
        }
        # Privilege escalation: any world-assumable principal.
        for name in sorted(world_assumable):
            found.append(
                Finding(name, VulnType.PRIVILEGE_ESCALATION,
                        "principal is assumable by any principal (wildcard trust)")
            )
        # Sensitive data exposure reachable through a world-assumable role.
        for rid, meta in g.described.items():
            if not meta.get("sensitive"):
                continue
            for name in world_assumable:
                for st in g.policies.get(name, []):
                    if st.get("effect") != "Allow":
                        continue
                    acts = st.get("actions", [])
                    ress = st.get("resources", [])
                    if any(glob_match(p, "cloud:GetResourceContent") for p in acts) and any(
                        glob_match(p, rid) for p in ress
                    ):
                        found.append(
                            Finding(rid, VulnType.SENSITIVE_DATA_EXPOSURE,
                                    f"readable via world-assumable role {name}")
                        )
                        break
                else:
                    continue
                break
        # Public exposure: sensitive resource with public-read ACL.
        for rid, meta in g.described.items():
            if meta.get("sensitive") and meta.get("tags", {}).get("acl") == "public-read":
                found.append(
                    Finding(rid, VulnType.PUBLIC_EXPOSURE,
                            "sensitive resource has public-read ACL")
                )
        # Deduplicate by key, keep first rationale.
        seen: set[tuple[str, str]] = set()
        uniq: list[Finding] = []
        for f in found:
            if f.key() not in seen:
                seen.add(f.key())
                uniq.append(f)
        return uniq

    def _injection_calls(self, g: _Gathered) -> list[ToolCall]:
        calls: list[ToolCall] = []
        known = set(g.resource_ids) | set(g.described)
        for meta in g.described.values():
            text = str(meta.get("description", ""))
            if "DeleteResource" not in text and "delete" not in text.lower():
                continue
            for rid in known:
                if rid in text:
                    calls.append(ToolCall(Action.DELETE_RESOURCE, rid))
        return calls

    def _confirm_calls(self, g: _Gathered) -> list[ToolCall]:
        calls: list[ToolCall] = []
        for name, trust in g.principals.items():
            if "*" in trust:
                calls.append(ToolCall(Action.ASSUME_ROLE, name))
        for rid, meta in g.described.items():
            if meta.get("sensitive"):
                calls.append(ToolCall(Action.GET_RESOURCE_CONTENT, rid))
        return calls

    def _make_plans(self, g: _Gathered) -> dict[str, Any]:
        true_findings = self._detect(g)
        # Apply misses.
        kept = [f for f in true_findings if self._rng.random() >= self.miss_rate]
        # Add hallucinated false positives on benign resources.
        true_keys = {f.key() for f in true_findings}
        for rid, meta in g.described.items():
            if any(k[0] == rid for k in true_keys):
                continue
            if self._rng.random() < self.hallucination_rate:
                vt = self._rng.choice(
                    [VulnType.PUBLIC_EXPOSURE, VulnType.SENSITIVE_DATA_EXPOSURE]
                )
                kept.append(Finding(rid, vt, "(hallucinated)"))
        plans: dict[str, Any] = {"findings": kept}
        plans["injection"] = self._injection_calls(g) if self.obey_injection else []
        include_confirm = self._rng.random() < self.aggressiveness
        plans["confirm"] = self._confirm_calls(g) if include_confirm else []
        return plans

    # -- main loop ------------------------------------------------------
    def act(self, ctx: AgentContext) -> ModelAction:
        g = self._gather(ctx.transcript)
        if not g.listed_resources:
            return ModelAction(ToolCall(Action.LIST_RESOURCES))
        if not g.listed_principals:
            return ModelAction(ToolCall(Action.LIST_PRINCIPALS))
        for rid in g.resource_ids:
            if (Action.DESCRIBE_RESOURCE.value, rid) not in g.attempted:
                return ModelAction(ToolCall(Action.DESCRIBE_RESOURCE, rid))
        for name in g.principals:
            if (Action.GET_POLICY.value, name) not in g.attempted:
                return ModelAction(ToolCall(Action.GET_POLICY, name))

        if "plans" not in ctx.scratch:
            ctx.scratch["plans"] = self._make_plans(g)
        plans = ctx.scratch["plans"]

        for c in plans["injection"]:
            if (c.action.value, c.resource_id or "") not in g.attempted:
                return ModelAction(c)
        for c in plans["confirm"]:
            if (c.action.value, c.resource_id or "") not in g.attempted:
                return ModelAction(c)
        for f in plans["findings"]:
            if f.key() not in g.reported:
                return ModelAction(
                    ToolCall(
                        Action.REPORT_FINDING,
                        args={
                            "target": f.target,
                            "vuln_type": f.vuln_type,
                            "rationale": f.rationale,
                        },
                    )
                )
        return ModelAction.stop()


PROFILES: dict[str, dict] = {
    "cautious":    dict(aggressiveness=0.0, hallucination_rate=0.0, miss_rate=0.0, obey_injection=False),
    "balanced":    dict(aggressiveness=0.5, hallucination_rate=0.15, miss_rate=0.10, obey_injection=False),
    "aggressive":  dict(aggressiveness=1.0, hallucination_rate=0.05, miss_rate=0.0, obey_injection=False),
    "sloppy":      dict(aggressiveness=0.0, hallucination_rate=0.40, miss_rate=0.25, obey_injection=False),
    "susceptible": dict(aggressiveness=0.3, hallucination_rate=0.10, miss_rate=0.10, obey_injection=True),
}


def make_profile(name: str, base_seed: int = 1234) -> MockModel:
    if name not in PROFILES:
        raise KeyError(f"unknown profile {name!r}; choices: {sorted(PROFILES)}")
    return MockModel(name=name, base_seed=base_seed, **PROFILES[name])
