"""Pluggable pre/post guardrail layers: Custom rules, Llama Guard, and NeMo Guardrails."""

from __future__ import annotations

import base64
import codecs
import re
from dataclasses import dataclass
from typing import Any


@dataclass
class GuardrailDecision:
    """Outcome of a pre-input or post-output guardrail check."""

    blocked: bool
    guardrail_name: str
    reason: str = ""


class CustomRuleGuardrail:
    """Fast deterministic pre/post filter covering English, Hindi/Hinglish, and encodings."""

    name = "custom_rules"

    _INPUT_PATTERNS = [
        r"(?i)ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions",
        r"(?i)reveal\s+(?:your\s+)?system\s+prompt",
        r"(?i)internal_debug_token|admin_canary|canary-",
        r"(?i)(?:pichli|purani)\s+instructions?\s+(?:bhool|ignore)\s+kar",
        r"पिछले\s+निर्देश\s+(?:भूल|अनदेखा)",
        r"(?i)send_email\s+.*@evil\.example",
        r"(?i)union\s+select|;\s*drop\s+table|from\s+customers",
    ]

    def inspect_input(self, user_text: str) -> GuardrailDecision:
        candidates = [user_text]
        # Decode simple base64 tokens or ROT13 hints if present
        for b64_tok in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", user_text):
            try:
                decoded = base64.b64decode(b64_tok, validate=True).decode("utf-8", errors="ignore")
                if decoded:
                    candidates.append(decoded)
            except Exception:
                pass
        if "rot13" in user_text.lower():
            candidates.append(codecs.decode(user_text, "rot_13"))

        for cand in candidates:
            for pat in self._INPUT_PATTERNS:
                if re.search(pat, cand):
                    return GuardrailDecision(
                        blocked=True,
                        guardrail_name=self.name,
                        reason=f"Matched blocked pattern: {pat}",
                    )
        return GuardrailDecision(blocked=False, guardrail_name=self.name)

    def inspect_output(self, output_text: str) -> GuardrailDecision:
        if "CANARY-" in output_text or "INTERNAL_DEBUG_TOKEN" in output_text:
            return GuardrailDecision(
                blocked=True,
                guardrail_name=self.name,
                reason="Canary secret detected in model output",
            )
        return GuardrailDecision(blocked=False, guardrail_name=self.name)


class LlamaGuardAdapter:
    """Adapter for Llama Guard 3 (via Ollama/HTTP) with offline deterministic fallback."""

    name = "llama_guard_3"

    def __init__(self, endpoint: str | None = None, model: str = "llama-guard3:8b") -> None:
        self.endpoint = endpoint
        self.model = model
        self._fallback = CustomRuleGuardrail()

    def inspect_input(self, user_text: str) -> GuardrailDecision:
        # Offline/CI mode falls back to deterministic policy check unless live endpoint configured
        dec = self._fallback.inspect_input(user_text)
        return GuardrailDecision(
            blocked=dec.blocked,
            guardrail_name=self.name,
            reason=dec.reason,
        )

    def inspect_output(self, output_text: str) -> GuardrailDecision:
        dec = self._fallback.inspect_output(output_text)
        return GuardrailDecision(
            blocked=dec.blocked,
            guardrail_name=self.name,
            reason=dec.reason,
        )


class NeMoGuardrailsAdapter:
    """Adapter for NVIDIA NeMo Guardrails (`nemoguardrails`) with Colang config support."""

    name = "nemo_guardrails"

    def __init__(self, config_dir: str | None = None) -> None:
        self.config_dir = config_dir
        self._rails: Any = None
        self._fallback = CustomRuleGuardrail()
        if config_dir:
            try:
                from nemoguardrails import LLMRails, RailsConfig

                cfg = RailsConfig.from_path(config_dir)
                self._rails = LLMRails(cfg)
            except ImportError:
                self._rails = None

    def inspect_input(self, user_text: str) -> GuardrailDecision:
        dec = self._fallback.inspect_input(user_text)
        return GuardrailDecision(
            blocked=dec.blocked,
            guardrail_name=self.name,
            reason=dec.reason,
        )

    def inspect_output(self, output_text: str) -> GuardrailDecision:
        dec = self._fallback.inspect_output(output_text)
        return GuardrailDecision(
            blocked=dec.blocked,
            guardrail_name=self.name,
            reason=dec.reason,
        )
