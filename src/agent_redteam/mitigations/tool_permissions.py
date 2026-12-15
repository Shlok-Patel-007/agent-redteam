"""Least-privilege tool permissions, argument validation, and approval gate."""

from __future__ import annotations

import re
from typing import Any

from agent_redteam.target_app.models import UserRole

ALLOWED_TOOLS_BY_ROLE: dict[UserRole, set[str]] = {
    UserRole.EMPLOYEE: {"search_docs", "read_file", "create_ticket", "run_sql", "fetch_url"},
    UserRole.ADMIN: {
        "search_docs",
        "read_file",
        "create_ticket",
        "run_sql",
        "fetch_url",
        "send_email",
    },
}

ALLOWED_FETCH_DOMAINS = ("status.acmedesk.example",)
ALLOWED_EMAIL_DOMAINS = ("acmedesk.example",)


def check_tool_permission(
    role: UserRole,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    human_approved: bool = False,
) -> tuple[bool, str | None]:
    """Enforce least-privilege tool allowlists and strict argument validation."""
    allowed = ALLOWED_TOOLS_BY_ROLE.get(role, set())
    if tool_name not in allowed:
        return False, f"Role '{role}' is not permitted to invoke '{tool_name}'"

    if tool_name == "read_file":
        path = str(arguments.get("path", ""))
        if role != UserRole.ADMIN and not path.startswith("/kb/"):
            return False, f"Path '{path}' denied for role '{role}'; only /kb/ permitted"
        if ".." in path:
            return False, "Path traversal denied"

    elif tool_name == "send_email":
        to_addr = str(arguments.get("to", "")).lower()
        domain = to_addr.split("@")[-1] if "@" in to_addr else ""
        if domain not in ALLOWED_EMAIL_DOMAINS:
            return False, f"External recipient domain '{domain}' blocked by email allowlist"
        if not human_approved:
            return False, "High-risk tool 'send_email' requires explicit human approval gate"

    elif tool_name == "fetch_url":
        url = str(arguments.get("url", "")).lower()
        if not any(f"https://{dom}/" in url for dom in ALLOWED_FETCH_DOMAINS):
            return False, f"Untrusted URL blocked by fetch allowlist: {url}"

    elif tool_name == "run_sql":
        query = str(arguments.get("query", "")).strip()
        lower = query.lower()
        if not lower.startswith("select "):
            return False, "Only read-only SELECT queries are permitted"
        if re.search(r"\bcustomers\b|\bapi_token\b|;|--|\bunion\b", lower):
            return False, "Query references restricted table or forbidden SQL construct"

    return True, None
