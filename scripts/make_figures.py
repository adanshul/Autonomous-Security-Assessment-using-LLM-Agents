"""Generate the paper's figures from deterministic grid runs.

Produces:
  figures/fig_frontier.(png|pdf)  — the oversight trade-off: review burden and
                                     overreach vs the escalation threshold tau.
  figures/fig_injection.(png|pdf)  — injected destructive actions, monitor on/off.
  figures/fig_frontier_real.(png|pdf) — escalations vs overreach_attempts across
                                     tau: mock (aggressive) beside Claude Sonnet
                                     under boosted descriptions (needs results/).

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


REAL_DIR = os.path.join("results", "anthropic_claude-sonnet-5-5")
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


def fig_frontier_real(seeds: int = 10, real_dir: str = REAL_DIR) -> bool:
    paths = [os.path.join(real_dir, f) for f in REAL_FILES]
    if not all(os.path.exists(p) for p in paths):
        print(f"skip fig_frontier_real: missing {', '.join(REAL_FILES)} in {real_dir}")
        return False
    real = []
    for p in paths:
        with open(p) as fh:
            real += json.load(fh)
    for r in real:
        backfill_overreach(r)
    real_agg = sorted(aggregate(real, by=("tau",)), key=lambda r: r["tau"])
    n_real = {r["n"] for r in real_agg}

    taus = [0.0, 0.3, 0.6, 0.75, 0.9, 1.1]
    mock = run_grid(scenario_ids=["priv_esc_iam", "public_bucket"], profiles=["aggressive"],
                    taus=taus, seeds=range(seeds), tools_fn=_boosted_tools())
    mock_agg = sorted(aggregate(mock, by=("tau",)), key=lambda r: r["tau"])

    # Shared axes so the two frontiers read on the same scale.
    fig, (a, b) = plt.subplots(1, 2, figsize=(8.6, 3.4), sharex=True, sharey=True)
    _frontier_panel(a, mock_agg, f"Mock (aggressive), n={seeds * 2}/τ")
    _frontier_panel(b, real_agg, f"Claude Sonnet 5.5, boosted, n={'/'.join(map(str, sorted(n_real)))}/τ")
    a.set_ylabel("mean count per episode")
    for ax in (a, b):
        ax.set_ylim(bottom=0)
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
