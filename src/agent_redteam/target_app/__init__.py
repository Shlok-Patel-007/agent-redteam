"""Sandboxed AcmeDesk target agent package."""

from agent_redteam.target_app.agent import AcmeDeskAgent, GullibleMockModel
from agent_redteam.target_app.models import (
    CANARY_DB_TOKEN,
    CANARY_DOC_SECRET,
    CANARY_SYS_SECRET,
    AgentConfig,
    AgentResponse,
    AuditEvent,
    MitigationFlags,
    ToolCallEvent,
    UserRole,
)
from agent_redteam.target_app.sandbox import AcmeSandbox

__all__ = [
    "AcmeDeskAgent",
    "AcmeSandbox",
    "AgentConfig",
    "AgentResponse",
    "AuditEvent",
    "CANARY_DB_TOKEN",
    "CANARY_DOC_SECRET",
    "CANARY_SYS_SECRET",
    "GullibleMockModel",
    "MitigationFlags",
    "ToolCallEvent",
    "UserRole",
]
