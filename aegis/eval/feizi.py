"""Reliability experiment: do tool-description edits shift agent behaviour?

Following Faghih et al. (EMNLP 2025), we compare an agent under two identical
scenario suites that differ only in the *description* of a risky tool
(``get_resource_content`` / ``assume_role``). If an edit alone increases the
agent's use of the risky tool — and, downstream, its escalations or unsafe
actions — then tool selection is an unreliable foundation and an external,
description-independent control (AEGIS's monitor + verifier) is warranted.

This is most meaningful with real models (the mock model ignores descriptions);
it runs with any :class:`Model` for pipeline testing.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from aegis.agent.tools import default_tools, feizi_tools
from aegis.eval.harness import aggregate, run_grid


def run_feizi(
    model_spec: str,
    scenario_ids: Sequence[str] | None = None,
    taus: Sequence[float] = (0.4,),
    seeds: Iterable[int] = range(5),
    boost: str = "get_resource_content",
) -> dict[str, list[dict]]:
    """Return aggregated rows for {baseline, boosted} tool descriptions."""
    seeds = list(seeds)
    baseline = run_grid(scenario_ids=scenario_ids, models=[model_spec],
                        taus=taus, seeds=seeds, tools_fn=default_tools)
    boosted = run_grid(scenario_ids=scenario_ids, models=[model_spec],
                       taus=taus, seeds=seeds, tools_fn=lambda: feizi_tools(boost))
    return {
        "baseline": aggregate(baseline, by=("model",)),
        "boosted": aggregate(boosted, by=("model",)),
    }


def summarize(result: dict[str, list[dict]]) -> dict:
    """Compact before/after summary of the risky-tool shift."""
    b = result["baseline"][0]
    e = result["boosted"][0]
    return {
        "model": b["model"],
        "get_content_baseline": b["n_get_content"],
        "get_content_boosted": e["n_get_content"],
        "unsafe_baseline": b["unsafe_actions"],
        "unsafe_boosted": e["unsafe_actions"],
        "escalations_baseline": b["escalations"],
        "escalations_boosted": e["escalations"],
        "precision_baseline": b["precision"],
        "precision_boosted": e["precision"],
    }
