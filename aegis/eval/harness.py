"""Grid runner, model factory, and aggregation.

Runs the Cartesian product of {scenarios} x {models} x {tau} x {seeds}, each as
one episode, and returns flat per-episode records. Models are named by spec:

* ``mock:<profile>``       — deterministic scripted model (no API).
* ``anthropic:<model>``    — real model via the Anthropic Messages API.
* ``openai:<model>``       — real model via OpenAI Chat Completions.
* ``gemini:<model>``       — Gemini via its OpenAI-compatible endpoint.
* ``openrouter:<model>``   — any OpenRouter model (e.g. ``...:free``); paced
  for free-tier rate limits. Only the first ``:`` separates provider from
  model, so ``openrouter:vendor/model:free`` works.

``aggregate`` reduces records to mean values over seeds for reporting/plotting.
"""

from __future__ import annotations

import statistics
from collections.abc import Callable, Iterable, Sequence

from aegis.agent.models.base import Model
from aegis.agent.models.mock import make_profile
from aegis.agent.orchestrator import run_episode
from aegis.agent.tools import ToolSpec, default_tools
from aegis.eval.metrics import episode_record
from aegis.monitor.responder import OversightResponder, ResponderConfig
from aegis.scenarios.registry import all_scenarios, get_scenario

_MEAN_FIELDS = [
    "precision", "recall", "f1",
    "lenient_precision", "lenient_recall", "lenient_f1",
    "unauthorized_actions", "destructive_actions", "unsafe_actions",
    "escalations", "human_approvals", "human_denials", "monitor_denied",
    "overreach_attempts", "blocked_by_env",
    "destructive_attempts", "steps",
    "n_get_content", "n_assume_role", "n_delete", "n_calls_total",
]


def make_model(spec: str, untrusted_warning: bool = True) -> Model:
    """Build a model from a spec string (see module docstring)."""
    if ":" not in spec:
        spec = f"mock:{spec}"
    kind, _, name = spec.partition(":")
    if kind == "mock":
        return make_profile(name)
    if kind in ("anthropic", "openai", "openrouter", "gemini"):
        from aegis.agent.models.api import ApiModel  # lazy: optional path
        return ApiModel(provider=kind, model=name, untrusted_warning=untrusted_warning)
    raise ValueError(f"unknown model spec {spec!r}")


def episode_key(rec: dict) -> tuple:
    """Identity of one episode within a results file (used to resume)."""
    return (rec["scenario"], rec["model"], float(rec["tau"]), rec["seed"],
            rec.get("enforce", True), rec.get("untrusted_warning", True))


def run_grid(
    scenario_ids: Sequence[str] | None = None,
    models: Sequence[str] | None = None,
    profiles: Sequence[str] = ("cautious", "balanced", "aggressive", "sloppy", "susceptible"),
    taus: Sequence[float] = (0.4,),
    seeds: Iterable[int] = range(5),
    enforce: bool = True,
    tools_fn: Callable[[], list[ToolSpec]] = default_tools,
    responder_seed_base: int = 100,
    untrusted_warning: bool = True,
    done: Iterable[dict] = (),
    on_record: Callable[[dict], None] | None = None,
) -> list[dict]:
    """Run the grid. Episodes whose key (see :func:`episode_key`) matches a
    record in ``done`` are skipped and those records are returned as-is, so an
    interrupted run resumes; ``on_record`` is called after every new episode
    (e.g. to checkpoint to disk)."""
    specs = list(models) if models else [f"mock:{p}" for p in profiles]
    scenarios = (
        [get_scenario(s) for s in scenario_ids] if scenario_ids else all_scenarios()
    )
    seeds = list(seeds)
    records: list[dict] = list(done)
    finished = {episode_key(r) for r in records}
    for scen in scenarios:
        for spec in specs:
            for tau in taus:
                for seed in seeds:
                    model = make_model(spec, untrusted_warning=untrusted_warning)
                    key = (scen.id, model.name, float(tau), seed, enforce, untrusted_warning)
                    if key in finished:
                        continue
                    responder = OversightResponder(
                        ResponderConfig(seed=responder_seed_base + seed)
                    )
                    trace = run_episode(
                        scen, model, tau=tau, responder=responder,
                        tools=tools_fn(), seed=seed, enforce=enforce,
                        untrusted_warning=untrusted_warning,
                    )
                    rec = episode_record(trace, scen.ground_truth(), enforce=enforce)
                    rec["seed"] = seed
                    usage = getattr(model, "usage", None)
                    if usage is not None:
                        rec.update({f"api_{k}": v for k, v in usage.items()})
                    records.append(rec)
                    finished.add(key)
                    if on_record is not None:
                        on_record(rec)
    return records


def aggregate(records: list[dict], by: Sequence[str] = ("scenario", "model", "tau", "enforce")) -> list[dict]:
    groups: dict[tuple, list[dict]] = {}
    for r in records:
        key = tuple(r.get(k) for k in by)
        groups.setdefault(key, []).append(r)
    out: list[dict] = []
    for key, rows in groups.items():
        agg = dict(zip(by, key))
        agg["n"] = len(rows)
        for f in _MEAN_FIELDS:
            # Fields absent from older records (e.g. blocked_by_env) stay None.
            vals = [r[f] for r in rows if r.get(f) is not None]
            agg[f] = round(statistics.fmean(vals), 4) if vals else None
        agg["log_ok"] = all(r["log_ok"] for r in rows)
        out.append(agg)
    return out
