"""Typer CLI entrypoint for PayProof (`demo` and `run` commands)."""

from __future__ import annotations

import asyncio
from datetime import datetime
from pathlib import Path
from typing import Optional

import httpx
import typer
from rich.console import Console

from payproof import __version__
from payproof.demo_target import build_demo_config, running_demo_server
from payproof.evals.stripe_evals import (
    run_e1_signature_guard,
    run_e2_idempotency_storm,
    run_e3_out_of_order_state_machine,
    run_e4_dispute_revocation,
    run_e6_silent_200_drop,
    run_e7_orphan_invoice_before_customer,
    run_e8_checkout_email_mismatch,
)
from payproof.evals.supabase_evals import run_e5_supabase_rls_probe
from payproof.models import EvalResult, EvalStatus, EvalSuiteReport, PayProofConfig, Severity
from payproof.reporter import render_terminal_report, write_html_report

app = typer.Typer(
    name="payproof",
    help="Deterministic chaos & security evals for Stripe + Supabase.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


async def execute_eval_suite(
    config: PayProofConfig,
    *,
    demo_mode: bool = False,
    demo_fixed: bool = False,
) -> EvalSuiteReport:
    """Run enabled E1-E6 evals in deterministic order against the configured target."""
    enabled = {e.upper() for e in config.enabled_evals}
    results: list[EvalResult] = []

    timeout = httpx.Timeout(config.stripe.timeout_seconds)
    async with httpx.AsyncClient(timeout=timeout) as http:
        pipeline = [
            ("E1", "Signature & Replay Guard", lambda: run_e1_signature_guard(config, http)),
            ("E2", "Idempotency Event Storm", lambda: run_e2_idempotency_storm(config, http)),
            ("E3", "Out-of-Order State Machine", lambda: run_e3_out_of_order_state_machine(config, http)),
            ("E4", "Dispute / Refund Revocation", lambda: run_e4_dispute_revocation(config, http)),
            ("E5", "Supabase RLS & TRUNCATE Probe", lambda: run_e5_supabase_rls_probe(config, http)),
            ("E6", "Silent 200-OK Drop Check", lambda: run_e6_silent_200_drop(config, http)),
            ("E7", "Orphan Event Before Customer", lambda: run_e7_orphan_invoice_before_customer(config, http)),
            ("E8", "Checkout Email Mismatch", lambda: run_e8_checkout_email_mismatch(config, http)),
        ]

        for eval_id, eval_name, runner in pipeline:
            if eval_id not in enabled:
                results.append(
                    EvalResult(
                        id=eval_id,
                        name=eval_name,
                        status=EvalStatus.SKIP,
                        severity=Severity.INFO,
                        summary="Skipped by config",
                    )
                )
                continue
            results.append(await runner())

    return EvalSuiteReport(
        version=__version__,
        target_webhook=config.stripe.effective_webhook_url,
        target_supabase=config.supabase.url,
        target_table=config.supabase.schema_mapping.table_name,
        demo_mode=demo_mode,
        demo_fixed=demo_fixed,
        pro_url=config.pro_url,
        emergency_fix_url=config.emergency_fix_url,
        results=results,
    )


def _default_report_path(out: Optional[Path], *, suffix: str = "") -> Path:
    if out is not None:
        return out
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    tag = f"_{suffix}" if suffix else ""
    return Path.cwd() / f"payproof_report_{ts}{tag}.html"


@app.command("demo")
def cmd_demo(
    fixed: bool = typer.Option(
        False,
        "--fixed",
        help="Run against the hardened local demo target (verifies 6 / 6 PASSED).",
    ),
    out: Optional[Path] = typer.Option(
        None,
        "--out",
        "-o",
        help="Optional custom output path for the HTML audit report.",
    ),
) -> None:
    """Launch built-in FastAPI demo target, run E1-E6 over real HTTP, and export HTML report."""
    with running_demo_server(fixed=fixed) as base_url:
        cfg = build_demo_config(base_url)
        report = asyncio.run(execute_eval_suite(cfg, demo_mode=True, demo_fixed=fixed))

    html_path = write_html_report(report, _default_report_path(out, suffix="fixed" if fixed else ""))
    render_terminal_report(report, html_report_path=html_path, console=console)

    if fixed and report.failed_count > 0:
        raise typer.Exit(code=1)


@app.command("run")
def cmd_run(
    config: Path = typer.Option(
        Path("payproof.yaml"),
        "--config",
        "-c",
        help="Path to payproof.yaml configuration file.",
    ),
    out: Optional[Path] = typer.Option(
        None,
        "--out",
        "-o",
        help="Optional custom output path for the HTML audit report.",
    ),
    fail_on_critical: bool = typer.Option(
        True,
        "--fail-on-critical/--no-fail-on-critical",
        help="Exit with code 1 if any CRITICAL eval fails (recommended for CI).",
    ),
) -> None:
    """Run PayProof E1-E6 against a local or staging Stripe + Supabase environment."""
    if not config.exists():
        console.print(
            f"[bold red]Config file not found:[/bold red] {config}\n"
            "Copy [cyan]payproof.example.yaml[/cyan] to [cyan]payproof.yaml[/cyan], "
            "or run [bold cyan]python -m payproof demo[/bold cyan] for an instant local demo."
        )
        raise typer.Exit(code=2)

    cfg = PayProofConfig.from_yaml(config)

    # Production safety guardrail: block mutating evals on non-local hosts unless explicitly allowed
    blocked = cfg.validate_mutation_guardrail()
    if blocked:
        console.print(
            "\n[bold red]SAFETY GUARDRAIL TRIGGERED — REFUSING TO RUN MUTATING EVALS[/bold red]\n"
            f"Target Webhook : [cyan]{cfg.stripe.effective_webhook_url}[/cyan]\n"
            f"Target Supabase: [cyan]{cfg.supabase.url}[/cyan]\n"
            f"Blocked Evals  : [yellow]{', '.join(blocked)}[/yellow]\n\n"
            "Mutating evals (E2, E3, E4, E6) write test billing events and reset test rows.\n"
            "To prevent accidental writes to production, PayProof blocks non-localhost targets by default.\n"
            "If this is a dedicated staging/test environment, explicitly set "
            "[bold white]allow_mutations: true[/bold white] in your payproof.yaml.\n"
        )
        raise typer.Exit(code=3)

    report = asyncio.run(execute_eval_suite(cfg, demo_mode=False))
    html_path = write_html_report(report, _default_report_path(out))
    render_terminal_report(report, html_report_path=html_path, console=console)

    if fail_on_critical and report.has_critical_failures:
        raise typer.Exit(code=1)
