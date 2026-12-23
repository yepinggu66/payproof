"""Unit & end-to-end tests for PayProof v0.1.0."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

from payproof.cli import execute_eval_suite
from payproof.demo_target import build_demo_config, running_demo_server
from payproof.models import (
    DEFAULT_EMERGENCY_FIX_URL,
    DEFAULT_PRO_URL,
    EvalStatus,
    PayProofConfig,
    SchemaMapping,
    Severity,
    StripeConfig,
    SupabaseConfig,
)
from payproof.reporter import write_html_report
from payproof.stripe_signer import (
    build_invoice_paid_event,
    serialize_event,
    sign_expired_payload,
    sign_payload,
    tamper_payload,
    verify_signature,
)


def test_stripe_hmac_signature_valid_roundtrip() -> None:
    secret = "whsec_test_123456"
    raw = serialize_event(build_invoice_paid_event("u_test"))
    now = int(time.time())
    sig = sign_payload(raw, secret, timestamp=now)

    assert sig.startswith(f"t={now},v1=")
    ok, reason = verify_signature(raw, sig, secret, now=now)
    assert ok is True
    assert reason == "ok"


def test_stripe_hmac_rejects_tampered_expired_and_empty() -> None:
    secret = "whsec_test_123456"
    raw = serialize_event(build_invoice_paid_event("u_test", plan="pro"))
    now = int(time.time())
    valid_sig = sign_payload(raw, secret, timestamp=now)

    ok_tamper, _ = verify_signature(tamper_payload(raw), valid_sig, secret, now=now)
    assert ok_tamper is False

    expired_sig = sign_expired_payload(raw, secret, age_seconds=900)
    ok_expired, reason = verify_signature(raw, expired_sig, secret, tolerance_seconds=300, now=now)
    assert ok_expired is False
    assert "expired" in reason.lower()

    ok_empty, _ = verify_signature(raw, "", secret, now=now)
    assert ok_empty is False


def test_mutation_safety_guardrail_blocks_non_local_by_default() -> None:
    cfg = PayProofConfig(
        stripe=StripeConfig(
            webhook_url="https://prod.example.com/functions/v1/stripe-webhook",
            webhook_secret="whsec_dummy",
        ),
        supabase=SupabaseConfig(
            url="https://xyz.supabase.co",
            service_role_key="dummy_svc",
            anon_key="dummy_anon",
        ),
        allow_mutations=False,
    )
    blocked = cfg.validate_mutation_guardrail()
    assert set(blocked) == {"E2", "E3", "E4", "E6", "E7", "E8"}

    cfg.allow_mutations = True
    assert cfg.validate_mutation_guardrail() == []


def test_end_to_end_demo_vulnerable_2_of_6_and_html_cta_links(tmp_path: Path) -> None:
    with running_demo_server(fixed=False) as base_url:
        cfg = build_demo_config(base_url)
        assert cfg.validate_mutation_guardrail() == []
        report = asyncio.run(execute_eval_suite(cfg, demo_mode=True, demo_fixed=False))

    by_id = {r.id: r for r in report.results}
    assert report.passed_count == 2
    assert report.failed_count == 6
    assert by_id["E1"].status == EvalStatus.PASS
    assert by_id["E3"].status == EvalStatus.PASS

    for fail_id in ("E2", "E4", "E5", "E6", "E7", "E8"):
        assert by_id[fail_id].status == EvalStatus.FAIL
        assert by_id[fail_id].severity == Severity.CRITICAL
        assert by_id[fail_id].fix_snippet.strip() != ""

    html_file = write_html_report(report, tmp_path / "payproof_report_vuln.html")
    assert html_file.exists()
    html_text = html_file.read_text(encoding="utf-8")
    assert DEFAULT_PRO_URL in html_text
    assert DEFAULT_EMERGENCY_FIX_URL in html_text
    assert 'target="_blank" rel="noopener noreferrer"' in html_text
    assert "#payproof-pro" not in html_text
    assert "#payproof-48h-fix" not in html_text


def test_end_to_end_demo_fixed_6_of_6_pass(tmp_path: Path) -> None:
    with running_demo_server(fixed=True) as base_url:
        cfg = build_demo_config(base_url)
        report = asyncio.run(execute_eval_suite(cfg, demo_mode=True, demo_fixed=True))

    assert report.passed_count == 8
    assert report.failed_count == 0
    assert report.has_critical_failures is False
    for r in report.results:
        assert r.status == EvalStatus.PASS

    html_file = write_html_report(report, tmp_path / "payproof_report_fixed.html")
    html_text = html_file.read_text(encoding="utf-8")
    assert "8 / 8" in html_text
    assert "All Evals Passed" in html_text


def test_custom_table_column_and_webhook_path_mapping() -> None:
    custom_mapping = SchemaMapping(
        table_name="billing_accounts",
        user_id_column="account_uid",
        plan_column="tier",
        role_column="access_role",
        status_column="sub_state",
        credits_column="token_balance",
        tamper_payload={"tier": "enterprise", "token_balance": 888888},
    )
    custom_webhook_path = "/api/v2/stripe-hook"

    with running_demo_server(
        fixed=True,
        schema_mapping=custom_mapping,
        webhook_path=custom_webhook_path,
    ) as base_url:
        cfg = build_demo_config(
            base_url,
            schema_mapping=custom_mapping,
            webhook_path=custom_webhook_path,
        )
        assert cfg.stripe.effective_webhook_url == f"{base_url}{custom_webhook_path}"
        report = asyncio.run(execute_eval_suite(cfg, demo_mode=True, demo_fixed=True))

    assert report.target_table == "billing_accounts"
    assert report.passed_count == 8
    assert report.failed_count == 0


def test_e7_distinguishes_crashing_500_handler_from_deliberate_503_retry() -> None:
    """Prove E7 Phase 2 fails when a webhook crashes with HTTP 500 even after customer row exists."""
    import httpx
    from payproof.evals.stripe_evals import run_e7_orphan_invoice_before_customer

    with running_demo_server(fixed=True) as base_url:
        cfg = build_demo_config(base_url)

        async def _run_crashing() -> object:
            async def _handler(request: httpx.Request) -> httpx.Response:
                if request.url.path.endswith("/stripe-webhook"):
                    return httpx.Response(500, json={"error": "unhandled crash"})
                # Forward PostgREST calls to the real local demo server
                async with httpx.AsyncClient() as real_http:
                    return await real_http.request(
                        request.method,
                        str(request.url),
                        headers=dict(request.headers),
                        content=request.content,
                    )

            transport = httpx.MockTransport(_handler)
            async with httpx.AsyncClient(transport=transport) as http:
                return await run_e7_orphan_invoice_before_customer(cfg, http)

        res = asyncio.run(_run_crashing())
        assert res.id == "E7"
        assert res.status == EvalStatus.FAIL
        assert "crashing handler" in res.summary.lower()
