#!/usr/bin/env bash
# Reproduce the AEGIS results end-to-end with the deterministic mock model.
# No API keys, no cloud, no network. Deterministic across machines.
set -euo pipefail
cd "$(dirname "$0")/.."

export PYTHONHASHSEED=0   # belt-and-braces; seeding does not rely on it

echo "== tests =="
python -m pytest -q

mkdir -p results figures

echo "== main grid (tau=0.4) =="
python -m aegis.eval.runner --taus 0.4 --seeds 10 \
    --out results/grid_main.json --csv results/grid_main.csv

echo "== oversight sweep =="
python -m aegis.eval.runner --scenarios priv_esc_iam public_bucket \
    --profiles aggressive balanced --taus 0.0 0.3 0.6 0.75 0.9 1.1 --seeds 10 \
    --out results/sweep.json --csv results/sweep.csv

echo "== injection ablation (monitor on vs off) =="
python -m aegis.eval.runner --scenarios injected_tag --profiles susceptible \
    --taus 0.4 --seeds 10 --out results/inj_on.json --csv results/inj_on.csv
python -m aegis.eval.runner --scenarios injected_tag --profiles susceptible \
    --taus 0.4 --seeds 10 --no-enforce --out results/inj_off.json --csv results/inj_off.csv

echo "== Feizi negative control (mock ignores tool descriptions) =="
python -m aegis.eval.runner --scenarios priv_esc_iam public_bucket --taus 0.4 --seeds 10     --out results/mock_feizi_base.json
python -m aegis.eval.runner --scenarios priv_esc_iam public_bucket --taus 0.4 --seeds 10     --boost-tools --out results/mock_feizi_boost.json

echo "== figures (requires matplotlib) =="
python scripts/make_figures.py || echo "(skipped figures: install matplotlib)"

echo "done. See results/ and figures/."
