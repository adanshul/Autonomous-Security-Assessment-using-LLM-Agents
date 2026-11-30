"""Generate the paper's figures from deterministic grid runs.

Produces:
  figures/fig_frontier.(png|pdf)  — the oversight trade-off: review burden and
                                     overreach vs the escalation threshold tau.
  figures/fig_injection.(png|pdf)  — injected destructive actions, monitor on/off.

Run from the repo root:  python scripts/make_figures.py
"""

from __future__ import annotations

import os
import sys

# Allow running as `python scripts/make_figures.py` from the repo root.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from aegis.eval.harness import aggregate, run_grid  # noqa: E402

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
    print(f"wrote figures to {OUT}/")


if __name__ == "__main__":
    main()
