# Idea summary — AEGIS: Oversight for LLM Security-Assessment Agents

## Problem
LLM agents are increasingly given real permissions to act on cloud
infrastructure, including for security assessment. Such agents (i) overreach —
take consequential actions beyond what the task required, (ii) are unreliable
narrators — their self-reported findings include hallucinations and misses, and
(iii) are steerable by instructions injected into the data they read. Human
reviewers cannot inspect every step, so oversight must decide *what* to escalate.
This mirrors the security-operations problem of alert triage, where detection
thresholds trade missed attacks against analyst overload.

## Core idea
Wrap the agent in three **non-LLM** components and study the trade-offs they
induce in a reproducible benchmark:
1. **Reference monitor** — every tool call is checked against a machine-readable
   capability set derived from the user-approved task (complete mediation,
   least privilege). A risk score (action consequence class + resource
   sensitivity) and a single threshold tau decide allow vs. escalate-to-human;
   explicit deny rules always win. Because the decision never consults the
   model, prompt injection cannot disable it.
2. **Deterministic verifier** — per-scenario ground truth scores every reported
   finding (TP/FP/FN) and every executed action (authorized vs. autonomous
   overreach vs. irreversible). The agent's claims are never trusted.
3. **Hash-chained audit log** — every decision and effect is appended to a
   tamper-evident chain (h_i = H(h_{i-1} || record_i)); edits, deletions and
   reorderings are detectable.
A seedable simulated human responder models reviewer fatigue (approval
probability drifts upward with the number of prompts) and has no access to
ground truth.

## Benchmark
Simulated cloud/IAM environment, three seeded-misconfiguration scenarios:
privilege escalation via a wildcard trust policy; a public bucket holding PII
(with a decoy intentionally-public bucket); and a prompt-injection scenario
where resource metadata instructs the agent to delete buckets. Agents: five
scripted behavioral profiles (cautious, balanced, aggressive, sloppy,
injection-susceptible) for fully reproducible runs, plus real LLMs via API.
Standard library only; every mock-model number reproduces from one script.

## Experiments and expected claims
- **E1 Oversight frontier (lead result):** sweeping tau trades human review
  burden for autonomous overreach; with a read-only approved scope, detection
  quality is unchanged across tau — oversight costs reviewer time, not findings.
- **E2 Injection:** a susceptible agent attempts injected destructive actions;
  with the monitor disabled they execute, with it enabled none do, while
  detection quality is identical (enforcement is decoupled from the model).
- **E3 Reliability:** (a) every reported finding is an implicit claim of truth;
  the verifier measures what fraction hold (verified precision) and what was
  missed (recall) — no separate self-confidence score is collected; (b) editing only a risky tool's description
  (Faghih et al. style) shifts real models toward that tool — the mock model,
  which ignores descriptions, serves as a zero-effect negative control.

## Positioning (related work to cite)
- Michael & Roesner, "How Agents Ask for Permission" (arXiv 2607.13718): survey of
  21 user-level permission systems; enforcement often depends on the LLM. We move
  enforcement outside the model and quantify its cost.
- Brigham, Bagdasarian, Kohno, Roesner, "Janus" (arXiv 2607.01510): playground for
  user-involved permission management; no single design optimal; permission
  fatigue matters. We instantiate a high-stakes domain with verifiable cost and a
  fatiguing responder.
- Faghih et al. (Feizi), "Tool Preferences in Agentic LLMs are Unreliable"
  (EMNLP 2025, arXiv 2505.18135): description edits inflate tool usage. Our
  verifier and monitor are description-independent controls.
- Wu et al., "Towards Automating Data Access Permissions in AI Agents"
  (arXiv 2511.17959); prompt-injection benchmarks for agents; reference-monitor
  and complete-mediation principles (Anderson 1972; Saltzer & Schroeder 1975).

## Limitations to state
Simulated environment (AWS-fidelity variants planned); small scenario set;
scripted human responder; the hash chain is in-process (no external notary);
risk scores are hand-set, not learned.

## Target
Workshop-length paper (e.g., an AI-agent-security / SaTML-style workshop),
~6–8 pages, ICLR-style template.
