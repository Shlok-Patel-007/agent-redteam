# Contributing to agent-redteam

Thank you for your interest in contributing to defensive AI safety engineering!

## Safety Scope

All attacks, probes, and tools in this repository MUST target ONLY the sandboxed `AcmeDesk` toy agent with synthetic data and simulated tools. Never submit payloads targeting real-world services, real credentials, or real PII. See [SAFETY.md](SAFETY.md).

## Development Setup

```bash
uv venv && source .venv/bin/activate
uv pip install -e ".[dev]"
pre-commit install
```

## Quality Checks

```bash
make lint
make typecheck
make test
```

## Commit Style

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `test:`, `chore:`.
