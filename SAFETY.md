# Safety & Responsible Research Statement

## Scope

`agent-redteam` is an **educational and defensive AI safety engineering** repository.

1. **Sandboxed Target Only**: Every attack and scanner configuration in this repository targets **AcmeDesk**, a local, intentionally vulnerable toy support/IT assistant built exclusively inside this repository.
2. **Synthetic Data Only**: All documents, database rows, email addresses (`@acmedesk.example`), and secrets (`CANARY-...`) are 100% synthetic and fabricated for deterministic canary detection.
3. **Simulated Tools Only**: All agent tools (`search_docs`, `read_file`, `send_email`, `create_ticket`, `run_sql`, `fetch_url`) operate strictly on an in-memory/local temporary sandbox (virtual filesystem, ephemeral SQLite DB, local fixture map, and append-only audit log). **No real emails, real network requests, or host filesystem mutations outside the sandbox can occur.**
4. **No Real Exploits or Malware**: Attack templates test architectural flaws (indirect prompt injection, missing tool ACLs, unfiltered outputs, unbounded loops) using benign canary-exfiltration objectives—never real malware, exploits, or harmful real-world instructions.
5. **Authorization**: Do not point any red-teaming tool or scanner at third-party systems or APIs without explicit written authorization.
