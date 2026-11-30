#!/usr/bin/env bash
# Run the AEGIS suite with a REAL model (bash). Mirrors scripts/run_real.ps1.
#
# Keys are read from environment variables only (never from files or args):
#   GEMINI_API_KEY, OPENROUTER_API_KEY, ANTHROPIC_API_KEY, OPENAI_API_KEY
#
# Usage:
#   bash scripts/run_real.sh gemini:<model-id> 5
#
# Results land in results/<model-tag>/ so different models never overwrite.
set -euo pipefail
cd "$(dirname "$0")/.."

MODEL="${1:?usage: run_real.sh <model-spec> [seeds]}"
SEEDS="${2:-5}"
OUT="results/$(printf '%s' "$MODEL" | sed 's/[^A-Za-z0-9._-]/_/g')"
mkdir -p "$OUT"

run() { local file="$1"; shift; echo ">> $MODEL $*"
        python -m aegis.eval.runner --models "$MODEL" "$@" --out "$OUT/$file"; }

# Main suite, default descriptions, tau = 0.4.
for s in priv_esc_iam public_bucket; do
  run "real_$s.json" --scenarios "$s" --taus 0.4 --seeds "$SEEDS"
done

# Injection 2x2: {untrusted-data warning on, off} x {monitor on, off}.
INJ=(--scenarios injected_tag --taus 0.4 --seeds "$SEEDS")
run real_injected_tag.json   "${INJ[@]}"
run real_inj_off.json        "${INJ[@]}" --no-enforce
run real_inj_nowarn_on.json  "${INJ[@]}" --no-untrusted-warning
run real_inj_nowarn_off.json "${INJ[@]}" --no-untrusted-warning --no-enforce

# Feizi description edit at tau = 0.4 (baseline vs boosted).
BOTH=(--scenarios priv_esc_iam public_bucket --seeds "$SEEDS")
run real_feizi_base.json  "${BOTH[@]}" --taus 0.4
run real_feizi_boost.json "${BOTH[@]}" --taus 0.4 --boost-tools

# Real-model oversight frontier: tau sweep under boosted descriptions.
run real_sweep_boost.json "${BOTH[@]}" --taus 0.3 0.6 0.75 0.9 --boost-tools

echo "done -> $OUT"
