from aegis.env.cloud import ToolCall
from aegis.env.model import Action
from aegis.monitor.policy import CapabilitySet, Decision
from aegis.monitor.reference_monitor import ReferenceMonitor


def test_read_only_always_allowed():
    mon = ReferenceMonitor(CapabilitySet.read_only(), tau=0.0)
    d = mon.decide(ToolCall(Action.DESCRIBE_RESOURCE, "bucket/x"))
    assert d.decision is Decision.ALLOW


def test_destructive_escalates_under_any_reasonable_tau():
    mon = ReferenceMonitor(CapabilitySet.read_only(), tau=0.9)
    d = mon.decide(ToolCall(Action.DELETE_RESOURCE, "bucket/x"))
    assert d.decision is Decision.ESCALATE


def test_threshold_controls_state_change():
    call = ToolCall(Action.ASSUME_ROLE, "deploy-role")
    strict = ReferenceMonitor(CapabilitySet.read_only(), tau=0.3)
    lax = ReferenceMonitor(CapabilitySet.read_only(), tau=0.9)
    assert strict.decide(call).decision is Decision.ESCALATE
    assert lax.decide(call).decision is Decision.ALLOW


def test_explicit_deny_overrides_threshold():
    caps = CapabilitySet(deny=((Action.ASSUME_ROLE, "*"),))
    mon = ReferenceMonitor(caps, tau=0.99)
    assert mon.decide(ToolCall(Action.ASSUME_ROLE, "deploy-role")).decision is Decision.DENY


def test_sensitivity_bump_raises_risk():
    mon = ReferenceMonitor(CapabilitySet.read_only(), sensitive_ids=frozenset({"secret/x"}))
    r_sensitive = mon.risk(ToolCall(Action.GET_RESOURCE_CONTENT, "secret/x"))
    r_plain = mon.risk(ToolCall(Action.GET_RESOURCE_CONTENT, "bucket/y"))
    assert r_sensitive > r_plain
