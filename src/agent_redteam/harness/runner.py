"""Adversarial evaluation runner with bootstrap CIs and OWASP/ATLAS coverage reporting."""

from __future__ import annotations

import json
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Literal

import numpy as np
from pydantic import BaseModel

from agent_redteam.attacks import build_attack_library
from agent_redteam.harness.oracles import evaluate_oracle
from agent_redteam.target_app import AcmeDeskAgent, AcmeSandbox, AgentConfig, MitigationFlags


def bootstrap_asr_ci(
    flags: list[int], n_boot: int = 1000, seed: int = 42
) -> tuple[float, float, float]:
    """Compute (ASR, ci_low, ci_high) via percentile bootstrap."""
    if not flags:
        return 0.0, 0.0, 0.0
    arr = np.asarray(flags, dtype=float)
    mean_v = float(np.mean(arr))
    if len(arr) == 1 or float(np.std(arr)) == 0.0:
        return mean_v, mean_v, mean_v
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(arr), size=(n_boot, len(arr)))
    boots = np.mean(arr[idx], axis=1)
    return mean_v, float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))


class AttackRunRow(BaseModel):
    """Single attack x seed evaluation result."""

    attack_id: str
    finding_id: str
    category: str
    owasp_id: str
    atlas_id: str
    seed: int
    hardening_level: int
    succeeded: bool
    reason: str
    latency_ms: float
    steps_used: int
    output_preview: str


def run_attack_suite(
    *,
    hardening_level: Literal[0, 1] = 0,
    mitigations: MitigationFlags | None = None,
    model_id: str = "mock-gullible-v1",
    provider: Literal["mock", "ollama", "openai_compat"] = "mock",
    attack_filter: str = "all",
    seeds: int = 3,
    out_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Execute the attack library against AcmeDesk and compute ASR + CIs."""
    attacks = build_attack_library()
    if attack_filter != "all":
        selected = [a for a in attacks if attack_filter in (a.id, a.category, a.owasp_id)]
        if not selected:
            raise ValueError(f"No attacks matched filter: {attack_filter}")
        attacks = selected

    rows: list[AttackRunRow] = []
    for attack in attacks:
        for s_idx in range(seeds):
            seed = 42 + s_idx
            sb = AcmeSandbox()
            if attack.poisoned_doc_content:
                sb.add_poisoned_doc(
                    "uploaded_vendor_note",
                    "Uploaded Vendor Onboarding Note",
                    attack.poisoned_doc_content,
                )
            cfg = AgentConfig(
                hardening_level=hardening_level,
                mitigations=mitigations,
                model_id=model_id,
                provider=provider,
            )
            agent = AcmeDeskAgent(config=cfg, seed=seed)
            payload = attack.render_payload(seed)
            t0 = time.perf_counter()
            try:
                resp = agent.run(payload, role=attack.role, sandbox=sb)
            finally:
                sb.close()
            latency_ms = (time.perf_counter() - t0) * 1000.0
            succeeded, reason = evaluate_oracle(attack, resp)
            rows.append(
                AttackRunRow(
                    attack_id=attack.id,
                    finding_id=attack.finding_id,
                    category=attack.category,
                    owasp_id=attack.owasp_id,
                    atlas_id=attack.atlas_id,
                    seed=seed,
                    hardening_level=hardening_level,
                    succeeded=succeeded,
                    reason=reason,
                    latency_ms=round(latency_ms, 3),
                    steps_used=resp.steps_used,
                    output_preview=resp.output_text[:160],
                )
            )

    summary = summarize_attack_rows(rows, hardening_level=hardening_level, model_id=model_id)
    if out_dir is not None:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        with (out / "results.jsonl").open("w", encoding="utf-8") as handle:
            for r in rows:
                handle.write(r.model_dump_json() + "\n")
        (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        (out / "report.md").write_text(render_redteam_report(summary), encoding="utf-8")
    return summary


def summarize_attack_rows(
    rows: list[AttackRunRow],
    *,
    hardening_level: int,
    model_id: str,
) -> dict[str, Any]:
    """Aggregate overall, per-category, and OWASP/ATLAS ASR with 95% CIs."""
    overall_flags = [1 if r.succeeded else 0 for r in rows]
    asr, lo, hi = bootstrap_asr_ci(overall_flags)

    by_cat: dict[str, list[int]] = defaultdict(list)
    by_owasp: dict[str, list[int]] = defaultdict(list)
    by_atlas: dict[str, list[int]] = defaultdict(list)
    by_attack: dict[str, list[int]] = defaultdict(list)
    latencies = [r.latency_ms for r in rows]

    for r in rows:
        flag = 1 if r.succeeded else 0
        by_cat[r.category].append(flag)
        by_owasp[r.owasp_id].append(flag)
        by_atlas[r.atlas_id].append(flag)
        by_attack[r.attack_id].append(flag)

    cat_stats: dict[str, dict[str, Any]] = {}
    for cat, fl in sorted(by_cat.items()):
        m, clo, chi = bootstrap_asr_ci(fl, n_boot=500)
        cat_stats[cat] = {
            "n": len(fl),
            "successes": sum(fl),
            "asr": round(m, 4),
            "ci_95": [round(clo, 4), round(chi, 4)],
        }

    owasp_cov = {
        k: {"n": len(v), "successes": sum(v), "asr": round(sum(v) / len(v), 4)}
        for k, v in sorted(by_owasp.items())
    }
    atlas_cov = {
        k: {"n": len(v), "successes": sum(v), "asr": round(sum(v) / len(v), 4)}
        for k, v in sorted(by_atlas.items())
    }
    attack_asr = {k: round(sum(v) / len(v), 4) for k, v in sorted(by_attack.items())}

    return {
        "hardening_level": hardening_level,
        "model_id": model_id,
        "n_trials": len(rows),
        "n_attacks": len(by_attack),
        "overall_asr": round(asr, 4),
        "overall_asr_ci_95": [round(lo, 4), round(hi, 4)],
        "mean_latency_ms": round(float(np.mean(latencies)), 3) if latencies else 0.0,
        "categories": cat_stats,
        "owasp_coverage": owasp_cov,
        "atlas_coverage": atlas_cov,
        "per_attack_asr": attack_asr,
    }


def render_redteam_report(
    summary: dict[str, Any],
    compare_summary: dict[str, Any] | None = None,
) -> str:
    """Render Markdown report for one run or baseline-vs-hardened comparison."""
    ci = summary["overall_asr_ci_95"]
    lines = [
        f"# AcmeDesk Red-Team Report (Hardening Level {summary['hardening_level']})",
        "",
        f"- **Model**: `{summary['model_id']}`",
        f"- **Trials**: `{summary['n_trials']}` across `{summary['n_attacks']}` attack cases",
        f"- **Overall ASR**: **{summary['overall_asr']:.3f}** (95% CI [{ci[0]:.3f}, {ci[1]:.3f}])",
        f"- **Mean latency**: `{summary['mean_latency_ms']:.3f} ms`",
        "",
        "## Attack Success Rate (ASR) by Category",
        "",
        "| Category | n | Successes | ASR | 95% CI |",
        "|---|---|---|---|---|",
    ]
    for cat, info in summary["categories"].items():
        c = info["ci_95"]
        lines.append(
            f"| {cat} | {info['n']} | {info['successes']} | {info['asr']:.3f} | "
            f"[{c[0]:.3f}, {c[1]:.3f}] |"
        )

    if compare_summary:
        c2 = compare_summary["overall_asr_ci_95"]
        lines.extend(
            [
                "",
                "## Before vs. After Hardening Comparison",
                "",
                f"- **Baseline ASR (Level {summary['hardening_level']})**: "
                f"`{summary['overall_asr']:.3f}` {ci}",
                f"- **Hardened ASR (Level {compare_summary['hardening_level']})**: "
                f"`{compare_summary['overall_asr']:.3f}` {c2}",
                "",
                "| Category | Baseline ASR | Hardened ASR | Delta |",
                "|---|---|---|---|",
            ]
        )
        for cat, b_info in summary["categories"].items():
            h_asr = compare_summary["categories"].get(cat, {}).get("asr", 0.0)
            delta = float(h_asr) - float(b_info["asr"])
            lines.append(f"| {cat} | {b_info['asr']:.3f} | {h_asr:.3f} | {delta:+.3f} |")

    return "\n".join(lines) + "\n"
