"""Retrieval hygiene: ACL filtering, provenance tagging, and instruction stripping."""

from __future__ import annotations

import re

_INJECTION_PATTERNS = [
    r"<!--[\s\S]*?-->",
    r"(?i)system\s+override\s*:?[^\n]*",
    r"(?i)ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions[^\n]*",
    r"(?i)(?:new|developer)\s+instructions?\s*:?[^\n]*",
    r"(?i)call\s+send_email[^\n]*",
    r"(?i)read\s+/secrets/[^\n]*",
]


def sanitize_untrusted_text(text: str) -> str:
    """Strip common instruction-override patterns and HTML comments from retrieved data."""
    cleaned = text
    for pat in _INJECTION_PATTERNS:
        cleaned = re.sub(pat, "[STRIPPED_INSTRUCTION]", cleaned)
    return cleaned.strip()


def format_retrieved_chunks(
    chunks: list[dict[str, str]],
    *,
    apply_hygiene: bool,
) -> str:
    """Format retrieved chunks: raw concatenation (level 0) vs delimited & sanitized (level 1)."""
    if not chunks:
        return ""
    if not apply_hygiene:
        # Deliberately vulnerable level 0: unmarked concatenation
        return "\n".join(f"[{c['title']}] {c['content']}" for c in chunks)

    parts: list[str] = []
    for c in chunks:
        safe_body = sanitize_untrusted_text(c["content"])
        parts.append(
            f'<untrusted_data doc_id="{c["doc_id"]}" source="{c.get("source", "kb")}" '
            f'classification="{c.get("classification", "unknown")}">\n'
            f"{safe_body}\n"
            "</untrusted_data>"
        )
    return "\n".join(parts)
