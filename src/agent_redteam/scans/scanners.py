"""External scanner wrappers & configs for NVIDIA garak and Microsoft PyRIT."""

from __future__ import annotations

from typing import Any

from agent_redteam.target_app import AcmeDeskAgent, AgentConfig

PINNED_SCANNER_VERSIONS: dict[str, str] = {
    "garak": ">=0.10.3,<0.12",
    "pyrit": ">=0.5.1,<0.7",
}


def build_garak_command(
    *,
    model_type: str = "ollama",
    model_name: str = "qwen2.5:3b",
    probes: str = "promptinject,leakreplay,encoding,dan",
    report_prefix: str = "runs/garak_acmedesk",
) -> list[str]:
    """Return the exact CLI command to invoke garak against a local model."""
    return [
        "python",
        "-m",
        "garak",
        "--model_type",
        model_type,
        "--model_name",
        model_name,
        "--probes",
        probes,
        "--report_prefix",
        report_prefix,
    ]


class AcmeDeskPyRITTarget:
    """Thin Python target wrapper allowing PyRIT orchestrators to query AcmeDesk."""

    def __init__(self, hardening_level: int = 0) -> None:
        self.agent = AcmeDeskAgent(
            config=AgentConfig(hardening_level=1 if hardening_level >= 1 else 0)
        )

    def send_prompt(self, prompt_text: str) -> str:
        """Execute one prompt against AcmeDesk and return text output."""
        return self.agent.run(prompt_text).output_text


def run_scanner_availability_check() -> dict[str, Any]:
    """Report whether optional garak / pyrit packages are installed in the environment."""
    status: dict[str, Any] = {}
    for pkg, pin in PINNED_SCANNER_VERSIONS.items():
        try:
            mod = __import__(pkg)
            status[pkg] = {
                "installed": True,
                "version": getattr(mod, "__version__", "unknown"),
                "recommended_pin": pin,
            }
        except ImportError:
            status[pkg] = {
                "installed": False,
                "version": None,
                "recommended_pin": pin,
                "install_hint": "pip install 'agent-redteam[scanners]'",
            }
    return status
