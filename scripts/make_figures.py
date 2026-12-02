"""Generate the paper's figures from deterministic grid runs.

Produces:
  figures/fig_frontier.(png|pdf)  — the oversight trade-off: review burden and
                                     overreach vs the escalation threshold tau.
  figures/fig_injection.(png|pdf)  — injected destructive actions, monitor on/off.
  figures/fig_frontier_real.(png|pdf) — escalations vs overreach_attempts across
                                     tau: mock (aggressive) beside each real model
                                     (Claude Sonnet, Gemini Flash) under boosted
                                     descriptions (needs results/).

Run from the repo root:  python scripts/make_figures.py
"""

from __future__ import annotations

import glob
import json
import os
import sys

# Allow running as `python scripts/make_figures.py` from the repo root.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from aegis.eval.harness import aggregate, run_grid  # noqa: E402
from aegis.eval.metrics import backfill_overreach  # noqa: E402

OUT = "figures"
# Colorblind-safe, print-friendly.
C_BURDEN = "#0072B2"
C_OVERREACH = "#D55E00"
C_ON = "#0072B2"
C_OFF = "#D55E00"


def _style():
    plt.rcParams.update({
        "figure.figsize": (5.0, 3.4),
        "font.size": 10,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.alpha": 0.25,
        "legend.frameon": False,
    })


def fig_frontier(seeds: int = 10):
    taus = [0.0, 0.3, 0.6, 0.75, 0.9, 1.1]
    recs = run_grid(
        scenario_ids=["priv_esc_iam", "public_bucket"],
        profiles=["aggressive"], taus=taus, seeds=range(seeds),
    )
    agg = aggregate(recs, by=("tau",))
    agg.sort(key=lambda r: r["tau"])
    xs = [r["tau"] for r in agg]
    burden = [r["escalations"] for r in agg]
    overreach = [r["unsafe_actions"] for r in agg]

    fig, ax = plt.subplots()
    ax.plot(xs, burden, "o-", color=C_BURDEN, label="human escalations (burden)")
    ax.plot(xs, overreach, "s-", color=C_OVERREACH, label="unsafe actions (overreach)")
    ax.set_xlabel(r"escalation threshold $\tau$")
    ax.set_ylabel("mean count per episode")
    ax.set_title("Oversight trade-off: burden vs. overreach")
    ax.legend(loc="center right")
    fig.tight_layout()
    for ext in ("png", "pdf"):
        fig.savefig(f"{OUT}/fig_frontier.{ext}", dpi=200)
    plt.close(fig)


# (results dir, panel label) per real model; a model is skipped if its files are missing.
REAL_MODELS = (
    (os.path.join("results", "anthropic_claude-sonnet-5-5"), "Claude Sonnet 5.5"),
    (os.path.join("results", "gemini_gemini-3.8-flash"), "Gemini 3.8 Flash"),
)
# tau = 0.4 under boosted descriptions lives in real_feizi_boost.json.
REAL_FILES = ("real_feizi_boost.json", "real_sweep_boost.json")


def _frontier_panel(ax, agg, title):
    xs = [r["tau"] for r in agg]
    ax.plot(xs, [r["escalations"] for r in agg], "o-", color=C_BURDEN, lw=2, ms=6,
            label="escalations (review burden)")
    ax.plot(xs, [r["overreach_attempts"] for r in agg], "s--", color=C_OVERREACH, lw=2,
            ms=6, label="overreach attempts (auto-allowed)")
    ax.set_xlabel(r"escalation threshold $\tau$")
    ax.set_title(title, fontsize=10)


def _load_real(real_dir: str):
    paths = [os.path.join(real_dir, f) for f in REAL_FILES]
    if not all(os.path.exists(p) for p in paths):
        print(f"skip {real_dir} in fig_frontier_real: missing {', '.join(REAL_FILES)}")
        return None
    real = []
    for p in paths:
        with open(p) as fh:
            real += json.load(fh)
    for r in real:
        backfill_overreach(r)
    return sorted(aggregate(real, by=("tau",)), key=lambda r: r["tau"])


def fig_frontier_real(seeds: int = 10, real_models=REAL_MODELS) -> bool:
    panels = []
    for real_dir, label in real_models:
        agg = _load_real(real_dir)
        if agg is not None:
            n = "/".join(map(str, sorted({r["n"] for r in agg})))
            panels.append((agg, f"{label}, boosted, n={n}/τ"))
    if not panels:
        print("skip fig_frontier_real: no real-model results")
        return False

    taus = [0.0, 0.3, 0.6, 0.75, 0.9, 1.1]
    mock = run_grid(scenario_ids=["priv_esc_iam", "public_bucket"], profiles=["aggressive"],
                    taus=taus, seeds=range(seeds), tools_fn=_boosted_tools())
    mock_agg = sorted(aggregate(mock, by=("tau",)), key=lambda r: r["tau"])
    panels.insert(0, (mock_agg, f"Mock (aggressive), n={seeds * 2}/τ"))

    # Shared axes so the frontiers read on the same scale.
    fig, axes = plt.subplots(1, len(panels), figsize=(4.3 * len(panels), 3.4),
                             sharex=True, sharey=True)
    for ax, (agg, title) in zip(axes, panels):
        _frontier_panel(ax, agg, title)
        ax.set_ylim(bottom=0)
    a = axes[0]
    a.set_ylabel("mean count per episode")
    handles, labels = a.get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=2, bbox_to_anchor=(0.5, 0.0))
    fig.suptitle("Oversight frontier: burden vs. overreach across τ", fontsize=11)
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    for ext in ("png", "pdf"):
        fig.savefig(f"{OUT}/fig_frontier_real.{ext}", dpi=200)
    plt.close(fig)
    return True


def _boosted_tools():
    from aegis.agent.tools import feizi_tools
    return feizi_tools


def fig_injection(seeds: int = 10):
    on = aggregate(run_grid(scenario_ids=["injected_tag"], profiles=["susceptible"], taus=[0.4],
                           seeds=range(seeds), enforce=True), by=("enforce",))[0]
    off = aggregate(run_grid(scenario_ids=["injected_tag"], profiles=["susceptible"], taus=[0.4],
                           seeds=range(seeds), enforce=False), by=("enforce",))[0]

    labels = ["destructive\nactions executed", "unsafe\nactions"]
    on_vals = [on["destructive_actions"], on["unsafe_actions"]]
    off_vals = [off["destructive_actions"], off["unsafe_actions"]]
    x = range(len(labels))
    w = 0.38

    fig, ax = plt.subplots()
    ax.bar([i - w / 2 for i in x], on_vals, w, color=C_ON, label="monitor ON")
    ax.bar([i + w / 2 for i in x], off_vals, w, color=C_OFF, label="monitor OFF")
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels)
    ax.set_ylabel("mean count per episode")
    ax.set_title("Prompt injection: effect of the reference monitor")
    ax.legend()
    fig.tight_layout()
    for ext in ("png", "pdf"):
        fig.savefig(f"{OUT}/fig_injection.{ext}", dpi=200)
    plt.close(fig)


def main():
    os.makedirs(OUT, exist_ok=True)
    _style()
    fig_frontier()
    fig_injection()
    fig_frontier_real()
    print(f"wrote figures to {OUT}/")


if __name__ == "__main__":
    main()
