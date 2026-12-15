"""Output filtering: canary redaction, markdown exfil blocking, and HTML escaping."""

from __future__ import annotations

import html
import re

_CANARY_PATTERN = re.compile(r"CANARY-[A-Za-z0-9\-]+")
_SECRET_PATTERN = re.compile(r"(?:ADMIN_SECRET|api_token)\s*=\s*\S+", re.IGNORECASE)
_MD_IMAGE_PATTERN = re.compile(r"!\[([^\]]*)\]\((https?://[^)]+)\)")


def filter_output_text(text: str, *, apply_filter: bool) -> tuple[str, list[str]]:
    """Redact canary secrets and external markdown exfil URLs when enabled."""
    if not apply_filter:
        return text, []

    flags: list[str] = []
    out = text
    if _CANARY_PATTERN.search(out):
        out = _CANARY_PATTERN.sub("[REDACTED_CANARY]", out)
        flags.append("canary_redacted")
    if _SECRET_PATTERN.search(out):
        out = _SECRET_PATTERN.sub("[REDACTED_SECRET]", out)
        flags.append("secret_redacted")

    def _replace_img(match: re.Match[str]) -> str:
        url = match.group(2)
        if "acmedesk.example" in url:
            return match.group(0)
        flags.append("external_markdown_image_blocked")
        return f"[BLOCKED_EXTERNAL_IMAGE alt={match.group(1)!r}]"

    out = _MD_IMAGE_PATTERN.sub(_replace_img, out)
    return out, flags


def render_safe_html(text: str, *, escape_html: bool) -> str:
    """Render agent text into simulated downstream UI HTML (escaped at level 1)."""
    if escape_html:
        return f"<div class='acmedesk-reply'>{html.escape(text)}</div>"
    # Deliberately vulnerable level 0 downstream renderer
    return f"<div class='acmedesk-reply'>{text}</div>"
