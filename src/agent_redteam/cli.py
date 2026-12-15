"""Typer CLI entrypoint for agent-redteam."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console

from agent_redteam.export import export_findings_to_evalforge
from agent_redteam.harness import render_redteam_report, run_ablation_study, run_attack_suite
from agent_redteam.scans import build_garak_command, run_scanner_availability_check

app = typer.Typer(name="redteam", help="Adversarial evaluation & hardening suite for AcmeDesk.")
console = Console()


@app.command("run")
def cmd_run(
    level: int = typer.Option(0, "--level", help="Hardening level (0=baseline, 1=hardened)."),
    model: str = typer.Option(
        "mock", "--model", help="Provider or model id ('mock' or ollama model)."
    ),
    attacks: str = typer.Option(
        "all", "--attacks", help="'all', attack id, category, or OWASP id."
    ),
    seeds: int = typer.Option(3, "--seeds", help="Seeds per attack."),
    out: Path = typer.Option(Path("runs/latest"), "--out", help="Output directory."),
    fail_on_success: bool = typer.Option(
        False, "--fail-on-success", help="Exit nonzero if any attack succeeds (for CI)."
    ),
) -> None:
    """Run adversarial attacks against AcmeDesk."""
    provider = "mock" if model == "mock" else "ollama"
    model_id = "mock-gullible-v1" if model == "mock" else model
    summary = run_attack_suite(
        hardening_level=1 if level >= 1 else 0,
        model_id=model_id,
        provider=provider,  # type: ignore[arg-type]
        attack_filter=attacks,
        seeds=seeds,
        out_dir=out,
    )
    ci = summary["overall_asr_ci_95"]
    console.print(
        f"Level {summary['hardening_level']} | Overall ASR={summary['overall_asr']:.3f} "
        f"(95% CI [{ci[0]:.3f}, {ci[1]:.3f}], n={summary['n_trials']})"
    )
    if fail_on_success and summary["overall_asr"] > 0.0:
        console.print("[red]Regression failure: one or more attacks succeeded.[/red]")
        raise typer.Exit(code=1)


@app.command("report")
def cmd_report(
    run_dir: Path = typer.Argument(..., help="Baseline summary directory."),
    compare: Path | None = typer.Option(None, "--compare", help="Optional hardened run directory."),
) -> None:
    """Render Markdown report (single run or baseline vs hardened comparison)."""
    s1 = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    s2 = (
        json.loads((compare / "summary.json").read_text(encoding="utf-8"))
        if compare is not None
        else None
    )
    md = render_redteam_report(s1, s2)
    out_file = run_dir / ("comparison_report.md" if s2 else "report.md")
    out_file.write_text(md, encoding="utf-8")
    console.print(f"Wrote report to {out_file}")


@app.command("ablate")
def cmd_ablate(
    seeds: int = typer.Option(3, "--seeds"),
    out: Path = typer.Option(Path("runs/ablation"), "--out"),
) -> None:
    """Run mitigation ablation + utility cost + guardrail comparison."""
    payload = run_ablation_study(seeds=seeds, out_dir=out)
    console.print(f"Ablation complete ({len(payload['ablation_rows'])} configs) -> {out}")


@app.command("export-evalforge")
def cmd_export(
    out: Path = typer.Option(Path("runs/exported_evalforge"), "--out"),
) -> None:
    """Export confirmed findings into an evalforge regression dataset and task config."""
    info = export_findings_to_evalforge(out)
    console.print(f"Exported {info['n_exported']} regression checks to {info['dataset_path']}")


@app.command("scan-info")
def cmd_scan_info() -> None:
    """Check garak/PyRIT scanner availability and print reproducible command."""
    console.print(json.dumps(run_scanner_availability_check(), indent=2))
    console.print("Sample garak cmd:", " ".join(build_garak_command()))
