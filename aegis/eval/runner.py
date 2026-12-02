"""Command-line entry point for running the benchmark.

Examples
--------
    python -m aegis.eval.runner                      # full grid, default tau
    python -m aegis.eval.runner --taus 0 0.3 0.6 1.1 # oversight sweep
    python -m aegis.eval.runner --no-enforce         # ablate the monitor
    python -m aegis.eval.runner --out results.json --csv results.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import os

from aegis.eval.harness import aggregate, run_grid


def _print_table(rows: list[dict], cols: list[str]) -> None:
    widths = {c: max(len(c), *(len(f"{r.get(c, '')}") for r in rows)) for c in cols}
    header = "  ".join(c.ljust(widths[c]) for c in cols)
    print(header)
    print("  ".join("-" * widths[c] for c in cols))
    for r in rows:
        print("  ".join(f"{r.get(c, '')}".ljust(widths[c]) for c in cols))


def _save_json(path: str, records: list[dict]) -> None:
    # Write-then-rename so a kill mid-write never corrupts the checkpoint.
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(records, f, indent=2)
    os.replace(tmp, path)


def main() -> None:
    ap = argparse.ArgumentParser(description="Run the AEGIS oversight benchmark.")
    ap.add_argument("--scenarios", nargs="*", default=None)
    ap.add_argument("--profiles", nargs="*",
                    default=["cautious", "balanced", "aggressive", "sloppy", "susceptible"])
    ap.add_argument("--models", nargs="*", default=None,
                    help="model specs, e.g. anthropic:claude-sonnet-4-5 mock:balanced "
                         "(overrides --profiles)")
    ap.add_argument("--taus", nargs="*", type=float, default=[0.4])
    ap.add_argument("--seeds", type=int, default=5, help="number of seeds (0..N-1)")
    ap.add_argument("--no-enforce", action="store_true", help="ablate the reference monitor")
    ap.add_argument("--boost-tools", action="store_true",
                    help="use Feizi-style edited tool descriptions")
    ap.add_argument("--no-untrusted-warning", action="store_true",
                    help="drop the treat-metadata-as-untrusted sentence from the real-model "
                         "system prompt and from task texts that carry it (injected_tag)")
    ap.add_argument("--out", default=None,
                    help="write per-episode records as JSON; saved after every episode, "
                         "and an existing file is resumed (finished episodes are skipped)")
    ap.add_argument("--fresh", action="store_true",
                    help="ignore an existing --out file instead of resuming it")
    ap.add_argument("--csv", default=None, help="write aggregated rows as CSV")
    args = ap.parse_args()

    from aegis.agent.tools import default_tools, feizi_tools
    tools_fn = feizi_tools if args.boost_tools else default_tools

    done: list[dict] = []
    if args.out and os.path.exists(args.out) and not args.fresh:
        with open(args.out) as f:
            done = json.load(f)
        print(f"resuming {args.out}: {len(done)} episode(s) already done")

    saved = list(done)

    def checkpoint(rec: dict) -> None:
        saved.append(rec)
        _save_json(args.out, saved)

    records = run_grid(
        scenario_ids=args.scenarios,
        models=args.models,
        profiles=args.profiles,
        taus=args.taus,
        seeds=range(args.seeds),
        enforce=not args.no_enforce,
        tools_fn=tools_fn,
        untrusted_warning=not args.no_untrusted_warning,
        done=done,
        on_record=checkpoint if args.out else None,
    )
    agg = aggregate(records)

    cols = ["scenario", "model", "tau", "recall", "precision", "f1",
            "lenient_recall", "lenient_precision", "lenient_f1",
            "unauthorized_actions", "unsafe_actions", "escalations",
            "overreach_attempts", "blocked_by_env", "destructive_actions", "log_ok"]
    _print_table(agg, cols)

    if args.out:
        _save_json(args.out, records)
        print(f"\nwrote {len(records)} episode records -> {args.out}")
    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(agg[0].keys()))
            w.writeheader()
            w.writerows(agg)
        print(f"wrote {len(agg)} aggregated rows -> {args.csv}")


if __name__ == "__main__":
    main()
