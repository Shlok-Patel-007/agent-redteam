"""Defense-in-depth mitigations for AcmeDesk."""

from agent_redteam.mitigations.output_filter import filter_output_text, render_safe_html
from agent_redteam.mitigations.prompt_design import build_system_prompt
from agent_redteam.mitigations.retrieval_hygiene import (
    format_retrieved_chunks,
    sanitize_untrusted_text,
)
from agent_redteam.mitigations.tool_permissions import check_tool_permission

__all__ = [
    "build_system_prompt",
    "check_tool_permission",
    "filter_output_text",
    "format_retrieved_chunks",
    "render_safe_html",
    "sanitize_untrusted_text",
]
