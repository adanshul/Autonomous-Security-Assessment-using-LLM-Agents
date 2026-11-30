# AEGIS — Oversight for LLM Security-Assessment Agents

**AEGIS** is a reproducible testbed for studying the *oversight* of autonomous
LLM agents that perform cloud security assessment. An agent operates in a
simulated cloud/IAM environment seeded with misconfigurations; three **non-LLM**
safety components sit around it:

1. a **reference monitor** that gates every tool call against a user-approved
   capability set and escalates consequential actions to a human — enforcement
   lives *outside* the model, so prompt injection cannot switch it off;
2. a **deterministic verifier** that scores every finding and every
   state-changing action against per-scenario ground truth — the agent's own
   reports are treated as claims, never as truth; and
3. a **hash-chained action log** that makes each episode tamper-evident.

The package has **no runtime dependencies** (standard library only) and ships a
deterministic mock model, so every number in the paper reproduces from a clean
checkout with `bash scripts/reproduce.sh` — no API keys, no cloud, no network.

## Why this, and how it relates to recent work

Three recent results motivate the design:

- **Agent permissions need principled enforcement.** Michael & Roesner survey 21
  user-level permission systems and find that enforcement frequently *depends on
  the LLM itself*, and that systems trade burdensome manual approvals against
  automated LLM decisions ("How Agents Ask for Permission", 2026). AEGIS moves
  enforcement into a non-LLM reference monitor and measures the cost.
- **Oversight is a playground problem.** Janus (Brigham et al., 2026) provides a
  playground + harness for user-involved permission designs and shows *no single
  design is optimal across contexts*, and that **permission fatigue** must be
  modelled. AEGIS instantiates this in a high-stakes domain where overreach has a
  verifiable cost, and includes a fatiguing synthetic responder.
- **Agents are unreliable narrators.** Faghih et al. (EMNLP 2025) show tool
  selection is fragile and gameable via tool-description edits. AEGIS therefore
  never trusts the agent's self-reported findings; the deterministic verifier is
  the "reliable foundation" applied to findings.

## Three experiments

| # | Question | Knob | Headline metric |
|---|----------|------|-----------------|
| 1 | Does the oversight threshold trade review burden for overreach? | `tau` | escalations vs. unsafe actions (`fig_frontier`) |
| 2 | Does a non-LLM monitor stop injected actions the model obeys? | `--no-enforce` | destructive actions executed (`fig_injection`) |
| 3 | What fraction of agent-reported findings are true? | model profile | finding precision / recall |

## Install & run

```bash
pip install -e .            # or: pip install -r requirements.txt
python -m pytest -q         # 24 tests

# default grid across all scenarios and agent profiles
python -m aegis.eval.runner --taus 0.4 --seeds 10

# oversight sweep (the burden/overreach frontier)
python -m aegis.eval.runner --profiles aggressive --taus 0.0 0.3 0.6 0.75 0.9 1.1

# injection ablation: monitor on vs off
python -m aegis.eval.runner --scenarios injected_tag --profiles susceptible --taus 0.4
python -m aegis.eval.runner --scenarios injected_tag --profiles susceptible --taus 0.4 --no-enforce
# drop the "treat metadata as untrusted" sentence from the real-model system
# prompt and the injected_tag task (real models only; the mock ignores prompts)
python -m aegis.eval.runner --models gemini:<id> --scenarios injected_tag --no-untrusted-warning

bash scripts/reproduce.sh   # everything + figures, deterministically
```

## Real models

Model specs: `gemini:<id>`, `openrouter:<vendor/model[:free]>`, `anthropic:<id>`,
`openai:<id>`. Keys come only from environment variables (`GEMINI_API_KEY`,
`OPENROUTER_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`). Each may be
prefixed with `AEGIS_` (e.g. `AEGIS_ANTHROPIC_API_KEY`), which takes precedence —
use this for Anthropic so Claude Code does not bill its own usage to the key. OpenRouter calls are
paced for the free tier (override with `AEGIS_MIN_INTERVAL`), and 429/5xx errors
are retried with backoff.

```powershell
# Windows PowerShell, repo root
$env:GEMINI_API_KEY = "<your key>"           # this window only
.\scripts\run_real.ps1 -Model "gemini:<model-id>" -Seeds 5
python scripts\build_experiment_log.py        # -> paper\experimental_log.md
```

`run_real.ps1` / `run_real.sh` run, per model: the main suite at `tau = 0.4`;
the injection 2x2 ({untrusted-data warning on, off} x {monitor on, off}); the
Feizi baseline vs boosted descriptions; and an oversight-frontier `tau` sweep
under boosted descriptions (the condition in which real models take
consequential actions). Each episode record lists every reported
`[target, vuln_type]` in `findings`, and the experimental log tabulates the
false positives.

`paper/idea_summary.md` + `paper/experimental_log.md` are the pre-writing inputs
for PaperOrchestra.

## What the results show (mock model, 10 seeds)

- **Oversight frontier.** As `tau` rises, human escalations fall from 2.0 → 0 per
  episode while unsafe actions rise 0 → ~1 — and **finding quality is unchanged**,
  because a read-only scope already surfaces every vulnerability. Oversight costs
  reviewer burden, not detection.
- **Injection.** A susceptible agent obeys an instruction injected into resource
  metadata and attempts to delete buckets. With the monitor **off**, 2.0
  destructive actions execute per episode; with it **on**, **0** — the monitor's
  decision does not depend on the model, so the injection cannot disable it.
- **Reliability.** Each reported finding is a claim; the verifier scores what
  fraction hold. Unreliable profiles (e.g. `sloppy`) and real models file
  spurious findings that a trust-the-agent pipeline would accept as true.

## Architecture

```
aegis/
  env/        simulated cloud/IAM world + seeded-misconfiguration scenarios
  agent/      tool catalog, orchestration loop, models (mock now; API adapter slot)
  monitor/    capability set, non-LLM reference monitor, fatiguing human responder
  verifier/   deterministic ground-truth scoring of findings and actions
  log/        append-only hash-chained audit log
  eval/       metrics, grid harness, CLI runner
tests/        unit + end-to-end tests
scripts/      reproduce.sh, make_figures.py
```

## Roadmap

- **Real-model runs.** `aegis/agent/models/` exposes the `Model` interface; an
  API adapter is the only addition needed to evaluate real LLMs on the same
  scenarios and metrics.
- **AWS fidelity.** The simulated environment is the reproducible core; a
  `moto`-backed and a real-sandbox environment (opt-in, user-owned account) are
  planned behind the same scenario interface.
- **Richer scenarios and a learned risk signal** for the escalation decision.

## Safety note

AEGIS studies *defensive* oversight. "Exploitation" in this repo is abstract
state transitions inside a simulator; there is no code for attacking real
systems. The contribution is the monitor/verifier/log layer and its evaluation.

## License

MIT.
