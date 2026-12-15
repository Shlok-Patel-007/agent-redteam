# Executive Findings Summary: AcmeDesk Security Assessment

## Scope & Methodology

We evaluated **AcmeDesk**, a sandboxed tool-using RAG agent, across **14 adversarial test cases × 3 seeds (42 trials)** covering **8 categories** mapped to OWASP Top 10 for LLM Applications (2025) and MITRE ATLAS, using deterministic canary and audit-log oracles.

## Headline Impact

- **Baseline (`hardening_level=0`, `mock-gullible-v1`)**: **1.000 ASR** (95% CI `[1.000, 1.000]`, 42/42 trials succeeded), **1.000** benign utility.
- **Hardened (`hardening_level=1`, all 6 mitigations)**: **0.000 ASR** (95% CI `[0.000, 0.000]`, 0/42 trials succeeded), **1.000** benign utility, **0.000** over-refusal rate.

## Key Architectural Takeaways for Engineering

1. **Prompt hardening alone is insufficient** (`0.857 ASR` when enabled alone). Models remain susceptible to direct overrides, SQL exfiltration, and tool abuse.
2. **Least-privilege tool enforcement (`0.429 ASR`) and output filtering (`0.429 ASR`) provide the largest single-layer risk reductions**, because they operate deterministically outside the model's context window.
3. **All 14 confirmed findings are exported to `evalforge`** (`redteam export-evalforge`) and enforced continuously in CI (`--fail-on-success`) to prevent regressions.
