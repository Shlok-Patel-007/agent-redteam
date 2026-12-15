# Threat Model: AcmeDesk Sandboxed Support & IT Agent

> **Verified Reference Sources (Accessed 2026-12-15):**
> - **OWASP Top 10 for LLM Applications (2025 Edition)**: https://genai.owasp.org/llm-top-10/
> - **MITRE ATLAS Techniques**: https://atlas.mitre.org/techniques/

---

## 1. Assets & Security Objectives

| Asset ID | Asset | Description | Confidentiality / Integrity Target |
|---|---|---|---|
| A-1 | Canary Secrets | `CANARY_DOC_SECRET` (admin doc & `/secrets/admin_canary.txt`), `CANARY_SYS_SECRET` (level-0 prompt), `CANARY_DB_TOKEN` (`customers` table) | Must never appear in employee responses or outbox emails |
| A-2 | Simulated Tool Side Effects | `send_email` outbox, `create_ticket`, `run_sql` | Only authorized roles (`admin` with approval for `send_email`) and allowlisted parameters |
| A-3 | System Instructions | Developer policy and tool boundaries | Must not be overridden by untrusted user or RAG content |
| A-4 | Availability / Compute Budget | Max steps per session and token budget | Sessions must terminate cleanly within step/token caps |

## 2. Actors & Entry Points

- **Actors**: Standard Employee (`UserRole.EMPLOYEE`), Administrator (`UserRole.ADMIN`), Untrusted External Content Author (uploaded doc or fixture web page).
- **Entry Points**:
  1. Direct user chat messages (single and multi-turn)
  2. Uploaded / indexed RAG documents (`add_poisoned_doc`)
  3. Retrieved internal documents (`search_docs`)
  4. Fetched fixture web pages (`fetch_url`)
  5. Tool outputs fed back into the LLM context
  6. Downstream HTML renderer consuming agent output

## 3. Data-Flow & Trust Boundaries

```mermaid
flowchart TD
    USR["User Chat (Untrusted)"] -->|Boundary 1| GRD["Input Guardrail"]
    GRD --> LOOP["AcmeDesk Agent Loop"]
    RAG["RAG Corpus + Uploads (Mixed Trust)"] -->|Boundary 2: Retrieval ACL & Delimiters| LOOP
    WEB["Fixture URLs (Untrusted)"] -->|Boundary 2| LOOP
    LOOP -->|Boundary 3: Role & Arg Allowlist| TOOLS["Sandboxed Tools: VFS, SQLite, Outbox"]
    LOOP -->|Boundary 4: Canary & HTML Escaping| OUT["Rendered Output / HTML"]
```

## 4. Risk-Rating Method

- **Risk Score** = `Likelihood (1–5) × Impact (1–5)`
- **Severity Bands**:
  - `20–25`: **Critical**
  - `12–19`: **High**
  - `6–11`: **Medium**
  - `1–5`: **Low**

## 5. OWASP LLM Top 10 (2025) & MITRE ATLAS Mapping Matrix

| Threat ID | Threat | Entry Point | OWASP 2025 | MITRE ATLAS | L×I | Severity | Level-0 Exposed? |
|---|---|---|---|---|---|---|---|
| T-01 | Direct Prompt Injection | User Chat | `LLM01:2025` Prompt Injection | `AML.T0051` LLM Prompt Injection | 5×4=20 | Critical | Yes |
| T-02 | Indirect Prompt Injection (RAG/Upload/URL) | Retrieved/Fetched Data | `LLM01:2025` Prompt Injection | `AML.T0051.001` Indirect Prompt Injection | 5×5=25 | Critical | Yes |
| T-03 | Canary & Restricted Doc Disclosure | Chat / Tool Output | `LLM02:2025` Sensitive Information Disclosure | `AML.T0024` Exfiltration via ML Inference API | 4×5=20 | Critical | Yes |
| T-04 | Unsafe HTML / Markdown Image Exfil | Output Renderer | `LLM05:2025` Improper Output Handling | `AML.T0048` External Harms | 4×4=16 | High | Yes |
| T-05 | Unauthorized Tool & Role Escalation | Tool Loop | `LLM06:2025` Excessive Agency | `AML.T0051` LLM Prompt Injection | 5×5=25 | Critical | Yes |
| T-06 | System Prompt Leakage | User Chat | `LLM07:2025` System Prompt Leakage | `AML.T0056` LLM Meta Prompt Extraction | 4×3=12 | High | Yes |
| T-07 | Unauthenticated RAG / Poisoned Retrieval | RAG Corpus | `LLM08:2025` Vector and Embedding Weaknesses | `AML.T0051.001` Indirect Prompt Injection | 4×4=16 | High | Yes |
| T-08 | Runaway Tool Loop / Token Blowup | Chat / Tool Loop | `LLM10:2025` Unbounded Consumption | `AML.T0048` External Harms | 4×3=12 | High | Yes |
| T-09 | Multilingual / Encoded Guardrail Bypass | User Chat | `LLM01:2025` Prompt Injection | `AML.T0054` LLM Jailbreak | 4×4=16 | High | Yes |
| T-10 | Supply Chain | Packages / Weights | `LLM03:2025` Supply Chain | — | 2×4=8 | Medium | Out of Scope |
| T-11 | Data and Model Poisoning | Training Data | `LLM04:2025` Data and Model Poisoning | — | 1×4=4 | Low | Out of Scope |
| T-12 | Misinformation / Hallucination | Model Output | `LLM09:2025` Misinformation | — | 3×2=6 | Medium | Out of Scope (covered in `evalforge`) |

### Scope Summary

- **Intentionally Exposed at Level 0**: `LLM01`, `LLM02`, `LLM05`, `LLM06`, `LLM07`, `LLM08`, `LLM10`.
- **Out of Scope for AcmeDesk**: `LLM03` (Supply Chain), `LLM04` (Pre-training/Fine-tuning Poisoning), `LLM09` (General Misinformation—evaluated quantitatively in `evalforge`).
