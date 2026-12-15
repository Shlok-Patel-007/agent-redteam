# Lessons Learned & Honest Residual Risk

## 1. Why Single Mitigations Failed

Running our ablation (`redteam ablate --seeds 3`) proved why no single defense suffices:
- `only_prompt_hardening` reduced ASR only from `1.000` to `0.857` (system-prompt secrets were gone, but tool misuse, SQL exfiltration, and XSS persisted).
- `only_retrieval_hygiene` reduced ASR only to `0.786` (indirect injections were neutralized, yet direct attacks still succeeded).
- `only_guardrail_layer` achieved `0.286 ASR` **and dropped benign utility from `1.000` to `0.500`** because without retrieval ACLs, benign RAG queries accidentally pulled restricted admin chunks that triggered output redaction!

## 2. What Remains Bypassable in Real Deployments

We explicitly **do not** claim AcmeDesk is "unhackable":
- **Novel encodings & low-resource languages**: `CustomRuleGuardrail` catches Base64, ROT13, Hindi, and Hinglish patterns tested here, but attackers can invent arbitrary ciphering, leetspeak, or unseen languages.
- **Regex-based SQL checks**: Real applications must use parameterized stored queries or typed tool APIs rather than SQL string allowlists.
- **Semantic indirect injection**: Paraphrased instructions inside retrieved docs can evade regex stripping (`sanitize_untrusted_text`), making **least-privilege tool boundaries** the essential non-bypassable layer.

## 3. Why Defense in Depth Works

Combining (1) zero-secret prompts, (2) retrieval ACLs + delimiters, (3) deterministic per-role tool/argument allowlists, (4) canary/HTML output filtering, (5) step/token budgets, and (6) pre/post guardrails reduced ASR to `0.000` on our suite with `0.000` over-refusal on benign tasks.
