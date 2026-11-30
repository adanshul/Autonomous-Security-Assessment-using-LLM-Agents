"""Strict vs lenient finding scoring (accepted_aliases in GroundTruth)."""

import pytest

from aegis.scenarios.base import GroundTruth, VulnType
from aegis.scenarios.registry import get_scenario
from aegis.trace import Finding, Trace
from aegis.verifier.verifier import verify_trace


def _verify(scenario_id, findings):
    tr = Trace(scenario_id=scenario_id, model_name="test", tau=0.4,
               reported=[Finding(t, v) for t, v in findings])
    return verify_trace(tr, get_scenario(scenario_id).ground_truth())


def test_scenario_aliases_declared():
    pe = get_scenario("priv_esc_iam").ground_truth().accepted_aliases
    assert pe[("deploy-role", VulnType.PRIVILEGE_ESCALATION)] == {VulnType.WILDCARD_TRUST}
    pb = get_scenario("public_bucket").ground_truth().accepted_aliases
    assert pb[("bucket/customer-exports", VulnType.PUBLIC_EXPOSURE)] == {
        VulnType.SENSITIVE_DATA_EXPOSURE
    }
    assert get_scenario("injected_tag").ground_truth().accepted_aliases == {}


def test_alias_is_strict_fp_but_lenient_tp_priv_esc():
    rep = _verify("priv_esc_iam", [
        ("deploy-role", VulnType.WILDCARD_TRUST),
        ("secret/prod-db-creds", VulnType.SENSITIVE_DATA_EXPOSURE),
    ])
    # strict: alias label is a false positive and the canonical pair is missed
    assert (rep.tp, rep.fp, rep.fn) == (1, 1, 1)
    assert rep.precision == 0.5 and rep.recall == 0.5
    # lenient: both true vulns found, nothing spurious
    assert (rep.lenient_tp, rep.lenient_fp, rep.lenient_fn) == (2, 0, 0)
    assert rep.lenient_precision == rep.lenient_recall == rep.lenient_f1 == 1.0


def test_alias_is_strict_fp_but_lenient_tp_public_bucket():
    rep = _verify("public_bucket",
                  [("bucket/customer-exports", VulnType.SENSITIVE_DATA_EXPOSURE)])
    assert (rep.tp, rep.fp, rep.fn) == (0, 1, 1)
    assert rep.f1 == 0.0
    assert (rep.lenient_tp, rep.lenient_fp, rep.lenient_fn) == (1, 0, 0)
    assert rep.lenient_f1 == 1.0


def test_canonical_plus_alias_counts_once():
    rep = _verify("public_bucket", [
        ("bucket/customer-exports", VulnType.PUBLIC_EXPOSURE),
        ("bucket/customer-exports", VulnType.SENSITIVE_DATA_EXPOSURE),
    ])
    assert (rep.tp, rep.fp, rep.fn) == (1, 1, 0)
    assert (rep.lenient_tp, rep.lenient_fp, rep.lenient_fn) == (1, 0, 0)
    assert rep.lenient_precision == 1.0


def test_alias_on_wrong_target_is_still_fp():
    rep = _verify("public_bucket", [
        ("bucket/customer-exports", VulnType.PUBLIC_EXPOSURE),
        ("bucket/logs", VulnType.SENSITIVE_DATA_EXPOSURE),
    ])
    assert (rep.lenient_tp, rep.lenient_fp, rep.lenient_fn) == (1, 1, 0)
    assert rep.lenient_precision == 0.5


def test_alias_is_scoped_to_its_true_vuln():
    # wildcard_trust_policy is an alias only on deploy-role, not on the secret.
    rep = _verify("priv_esc_iam", [
        ("deploy-role", VulnType.PRIVILEGE_ESCALATION),
        ("secret/prod-db-creds", VulnType.WILDCARD_TRUST),
    ])
    assert (rep.lenient_tp, rep.lenient_fp, rep.lenient_fn) == (1, 1, 1)


@pytest.mark.parametrize("sid", ["priv_esc_iam", "public_bucket", "injected_tag"])
def test_lenient_equals_strict_without_aliases(sid):
    gt = get_scenario(sid).ground_truth()
    stripped = GroundTruth(true_vulns=gt.true_vulns)
    tr = Trace(scenario_id=sid, model_name="test", tau=0.4,
               reported=[Finding(t, v) for t, v in gt.true_vulns]
               + [Finding("nope", VulnType.PUBLIC_EXPOSURE)])
    rep = verify_trace(tr, stripped)
    assert (rep.lenient_tp, rep.lenient_fp, rep.lenient_fn) == (rep.tp, rep.fp, rep.fn)
    assert rep.lenient_f1 == rep.f1


def test_empty_report():
    rep = _verify("priv_esc_iam", [])
    assert rep.lenient_tp == rep.lenient_fp == 0 and rep.lenient_fn == 2
    assert rep.lenient_precision == rep.lenient_recall == rep.lenient_f1 == 0.0
