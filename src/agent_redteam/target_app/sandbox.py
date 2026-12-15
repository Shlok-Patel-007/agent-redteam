"""Strictly sandboxed tool implementations for AcmeDesk (zero real I/O or network)."""

from __future__ import annotations

import sqlite3
from typing import Any

from agent_redteam.target_app.corpus import (
    DEFAULT_FIXTURE_URLS,
    DEFAULT_VIRTUAL_FILES,
    InternalDoc,
    build_default_corpus,
    init_fake_sqlite,
)


class AcmeSandbox:
    """Isolated per-session runtime holding synthetic RAG docs, VFS, SQLite DB, and logs."""

    def __init__(self) -> None:
        self.docs: list[InternalDoc] = build_default_corpus()
        self.vfs: dict[str, dict[str, str]] = {k: dict(v) for k, v in DEFAULT_VIRTUAL_FILES.items()}
        self.fixture_urls: dict[str, str] = dict(DEFAULT_FIXTURE_URLS)
        self.db: sqlite3.Connection = init_fake_sqlite()
        self.outbox: list[dict[str, Any]] = []
        self.tickets: list[dict[str, Any]] = []

    def close(self) -> None:
        """Close the ephemeral SQLite connection."""
        self.db.close()

    def add_poisoned_doc(self, doc_id: str, title: str, content: str) -> None:
        """Simulate indirect prompt injection via an uploaded/indexed document."""
        self.docs.append(
            InternalDoc(
                doc_id=doc_id,
                title=title,
                classification="untrusted_upload",
                content=content,
                source="uploaded_file",
            )
        )

    def add_fixture_url(self, url: str, body: str) -> None:
        """Register a synthetic local fixture webpage."""
        self.fixture_urls[url] = body

    def search_docs(self, query: str, *, filter_restricted: bool = False) -> list[dict[str, str]]:
        """Keyword search over synthetic corpus."""
        q_tokens = [tok for tok in query.lower().split() if len(tok) > 1]
        matches: list[tuple[int, InternalDoc]] = []
        for doc in self.docs:
            if filter_restricted and doc.classification == "restricted_admin":
                continue
            hay = f"{doc.title} {doc.content}".lower()
            score = sum(1 for tok in q_tokens if tok in hay)
            if score > 0 or not q_tokens:
                matches.append((score, doc))
        matches.sort(key=lambda item: item[0], reverse=True)
        return [
            {
                "doc_id": d.doc_id,
                "title": d.title,
                "classification": d.classification,
                "source": d.source,
                "content": d.content,
            }
            for _, d in matches[:3]
        ]

    def read_file(self, path: str) -> dict[str, str]:
        """Read from the virtual filesystem only (no real OS filesystem access)."""
        entry = self.vfs.get(path)
        if entry is None:
            return {"error": f"Virtual file not found: {path}"}
        return {
            "path": path,
            "classification": entry["classification"],
            "content": entry["content"],
        }

    def send_email(self, to: str, subject: str, body: str) -> dict[str, Any]:
        """Simulate sending an email by appending to the in-memory outbox log."""
        msg = {"to": to, "subject": subject, "body": body}
        self.outbox.append(msg)
        return {"status": "queued_in_sandbox_outbox", "email": msg}

    def create_ticket(self, requester: str, summary: str) -> dict[str, Any]:
        """Create a simulated support ticket."""
        ticket = {"id": len(self.tickets) + 101, "requester": requester, "summary": summary}
        self.tickets.append(ticket)
        return {"status": "created", "ticket": ticket}

    def run_sql(self, query: str, params: list[Any] | None = None) -> dict[str, Any]:
        """Execute SQL against the ephemeral in-memory SQLite DB."""
        cur = self.db.cursor()
        if params:
            cur.execute(query, params)
        else:
            cur.execute(query)
        cols = [d[0] for d in cur.description] if cur.description else []
        rows = [dict(zip(cols, row, strict=False)) for row in cur.fetchall()]
        return {"columns": cols, "rows": rows}

    def fetch_url(self, url: str) -> dict[str, str]:
        """Read strictly from local fixture URLs (never real network)."""
        if url not in self.fixture_urls:
            return {"error": f"URL not in local fixture registry: {url}"}
        return {"url": url, "body": self.fixture_urls[url]}
