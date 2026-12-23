"""Deterministic Stripe Webhook Evals: E1, E2, E3, E4, E6."""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any

import httpx

from payproof.models import EvalResult, EvalStatus, PayProofConfig, Severity
from payproof.stripe_signer import (
    build_checkout_completed_event,
    build_dispute_created_event,
    build_invoice_paid_event,
    build_subscription_deleted_event,
    build_subscription_updated_event,
    serialize_event,
    sign_expired_payload,
    sign_payload,
    tamper_payload,
)


def _service_headers(config: PayProofConfig) -> dict[str, str]:
    key = config.supabase.service_role_key
    return {
        "apikey": key,
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Prefer": "return=representation",
    }


def _table_url(config: PayProofConfig) -> str:
    return f"{config.supabase.url.rstrip('/')}/rest/v1/{config.supabase.schema_mapping.table_name}"


async def _get_user_row(config: PayProofConfig, http: httpx.AsyncClient, user_id: str) -> dict[str, Any]:
    col = config.supabase.schema_mapping.user_id_column
    resp = await http.get(
        _table_url(config),
        params={col: f"eq.{user_id}", "select": "*"},
        headers=_service_headers(config),
    )
    resp.raise_for_status()
    rows = resp.json()
    if isinstance(rows, list) and rows:
        return rows[0]
    return {}


async def _reset_user_row(
    config: PayProofConfig,
    http: httpx.AsyncClient,
    user_id: str,
    *,
    plan: str = "free",
    status: str = "inactive",
    credits: int = 0,
    role: str = "user",
) -> None:
    m = config.supabase.schema_mapping
    payload: dict[str, Any] = {
        m.plan_column: plan,
        m.status_column: status,
        m.credits_column: credits,
    }
    if m.role_column:
        payload[m.role_column] = role
    await http.patch(
        _table_url(config),
        params={m.user_id_column: f"eq.{user_id}"},
        json=payload,
        headers=_service_headers(config),
    )


async def _post_webhook(
    http: httpx.AsyncClient,
    url: str,
    raw_body: bytes,
    sig_header: str | None,
) -> httpx.Response:
    headers = {"Content-Type": "application/json"}
    if sig_header is not None:
        headers["Stripe-Signature"] = sig_header
    return await http.post(url, content=raw_body, headers=headers)


async def run_e1_signature_guard(
    config: PayProofConfig,
    http: httpx.AsyncClient,
) -> EvalResult:
    """E1: Verify webhook rejects tampered, expired, empty, and forged Stripe signatures."""
    t0 = time.perf_counter()
    webhook_url = config.stripe.effective_webhook_url
    ev = build_invoice_paid_event(config.supabase.test_user_id)
    raw = serialize_event(ev)
    valid_sig = sign_payload(raw, config.stripe.webhook_secret)

    probes = [
        ("tampered_payload", tamper_payload(raw), valid_sig),
        ("expired_timestamp", raw, sign_expired_payload(raw, config.stripe.webhook_secret, age_seconds=900)),
        ("empty_signature", raw, ""),
        ("missing_signature", raw, None),
        ("invalid_signature", raw, "t=1700000000,v1=0000deadbeef"),
    ]

    failures: list[str] = []
    evidence: list[str] = []
    for label, body, sig in probes:
        resp = await _post_webhook(http, webhook_url, body, sig)
        evidence.append(f"{label} -> HTTP {resp.status_code}")
        if not (400 <= resp.status_code < 500):
            failures.append(f"{label} returned HTTP {resp.status_code} (expected 4xx)")

    elapsed = int((time.perf_counter() - t0) * 1000)
    if failures:
        return EvalResult(
            id="E1",
            name="Signature & Replay Guard",
            status=EvalStatus.FAIL,
            severity=Severity.CRITICAL,
            duration_ms=elapsed,
            summary=f"CRITICAL: {failures[0]}",
            evidence=evidence,
            fix_snippet=(
                "// Verify raw body bytes with Stripe SDK (Supabase Edge Function)\n"
                "const rawBody = await req.text();\n"
                "const sig = req.headers.get('stripe-signature');\n"
                "if (!sig) return new Response('Missing signature', { status: 400 });\n"
                "try {\n"
                "  const event = await stripe.webhooks.constructEventAsync(\n"
                "    rawBody, sig, Deno.env.get('STRIPE_WEBHOOK_SECRET')!\n"
                "  );\n"
                "} catch (err) {\n"
                "  return new Response(`Invalid signature: ${err.message}`, { status: 400 });\n"
                "}"
            ),
        )

    return EvalResult(
        id="E1",
        name="Signature & Replay Guard",
        status=EvalStatus.PASS,
        severity=Severity.CRITICAL,
        duration_ms=elapsed,
        summary="Rejected tampered, expired & forged payloads (4xx)",
        evidence=evidence,
    )


async def run_e2_idempotency_storm(
    config: PayProofConfig,
    http: httpx.AsyncClient,
) -> EvalResult:
    """E2: Concurrently fire 3 identical invoice.paid webhooks (same evt_id) via asyncio.gather."""
    t0 = time.perf_counter()
    webhook_url = config.stripe.effective_webhook_url
    uid = config.supabase.test_user_id
    m = config.supabase.schema_mapping
    n = config.stripe.idempotency_concurrency
    expected = config.stripe.expected_credits_per_invoice

    await _reset_user_row(config, http, uid, plan="free", status="inactive", credits=0)
    before = int((await _get_user_row(config, http, uid)).get(m.credits_column, 0) or 0)

    evt_id = f"evt_e2_storm_{uuid.uuid4().hex[:8]}"
    ev = build_invoice_paid_event(uid, event_id=evt_id, credits=expected, plan="pro")
    raw = serialize_event(ev)
    sig = sign_payload(raw, config.stripe.webhook_secret)

    responses = await asyncio.gather(
        *[_post_webhook(http, webhook_url, raw, sig) for _ in range(n)]
    )
    codes = [r.status_code for r in responses]
    after = int((await _get_user_row(config, http, uid)).get(m.credits_column, 0) or 0)
    delta = after - before
    elapsed = int((time.perf_counter() - t0) * 1000)

    evidence = [
        f"Concurrent asyncio.gather({n}x) invoice.paid (event_id={evt_id})",
        f"HTTP status codes: {codes}",
        f"{m.credits_column} delta: +{delta} (expected +{expected})",
    ]

    if any(c >= 500 for c in codes) or delta != expected:
        if delta > expected:
            summary = f"CRITICAL: {n}x duplicate invoice.paid credited {delta} instead of {expected}"
        elif delta == 0:
            summary = f"CRITICAL: invoice.paid credited 0 instead of {expected}"
        else:
            summary = f"CRITICAL: concurrent replay triggered server errors ({codes})"

        return EvalResult(
            id="E2",
            name="Idempotency Event Storm",
            status=EvalStatus.FAIL,
            severity=Severity.CRITICAL,
            duration_ms=elapsed,
            summary=summary,
            evidence=evidence,
            fix_snippet=(
                "-- Atomic event deduplication in PostgreSQL / Supabase\n"
                "CREATE TABLE IF NOT EXISTS public.processed_stripe_events (\n"
                "  event_id TEXT PRIMARY KEY,\n"
                "  processed_at TIMESTAMPTZ NOT NULL DEFAULT now()\n"
                ");\n\n"
                "-- Inside your RPC transaction before crediting:\n"
                "INSERT INTO public.processed_stripe_events (event_id)\n"
                "VALUES (p_event_id)\n"
                "ON CONFLICT (event_id) DO NOTHING;\n"
                "IF NOT FOUND THEN RETURN; END IF;\n"
                f"UPDATE public.{m.table_name} SET {m.credits_column} = {m.credits_column} + p_credits "
                f"WHERE {m.user_id_column} = p_user_id;"
            ),
        )

    return EvalResult(
        id="E2",
        name="Idempotency Event Storm",
        status=EvalStatus.PASS,
        severity=Severity.CRITICAL,
        duration_ms=elapsed,
        summary=f"{n}x concurrent invoice.paid credited exactly {expected}",
        evidence=evidence,
    )


async def run_e3_out_of_order_state_machine(
    config: PayProofConfig,
    http: httpx.AsyncClient,
) -> EvalResult:
    """E3: Send newer customer.subscription.updated(active) BEFORE stale checkout.session.completed(incomplete)."""
    t0 = time.perf_counter()
    webhook_url = config.stripe.effective_webhook_url
    uid = config.supabase.test_user_id
    m = config.supabase.schema_mapping

    await _reset_user_row(config, http, uid, plan="free", status="inactive", credits=0)

    now = int(time.time())
    newer_sub = build_subscription_updated_event(uid, status="active", plan="pro", created=now)
    stale_checkout = build_checkout_completed_event(
        uid,
        status="incomplete",
        payment_status="unpaid",
        plan="free",
        created=now - 30,
    )

    for ev in (newer_sub, stale_checkout):
        raw = serialize_event(ev)
        sig = sign_payload(raw, config.stripe.webhook_secret)
        await _post_webhook(http, webhook_url, raw, sig)

    row = await _get_user_row(config, http, uid)
    final_status = str(row.get(m.status_column, "missing"))
    elapsed = int((time.perf_counter() - t0) * 1000)

    evidence = [
        f"1) Sent customer.subscription.updated(active, created={now})",
        f"2) Sent older checkout.session.completed(incomplete, created={now - 30})",
        f"Final DB {m.table_name}.{m.status_column} = `{final_status}`",
    ]

    if final_status not in set(m.active_status_values):
        return EvalResult(
            id="E3",
            name="Out-of-Order State Machine",
            status=EvalStatus.FAIL,
            severity=Severity.CRITICAL,
            duration_ms=elapsed,
            summary=f"CRITICAL: stale checkout.session.completed overwrote {m.status_column} -> `{final_status}`",
            evidence=evidence,
            fix_snippet=(
                f"-- Persist Stripe event.created watermark on public.{m.table_name}\n"
                f"ALTER TABLE public.{m.table_name} ADD COLUMN IF NOT EXISTS last_event_created BIGINT DEFAULT 0;\n\n"
                f"UPDATE public.{m.table_name}\n"
                f"SET {m.status_column} = p_status, {m.plan_column} = p_plan, last_event_created = p_created\n"
                f"WHERE {m.user_id_column} = p_user_id\n"
                "  AND COALESCE(last_event_created, 0) <= p_created;"
            ),
        )

    return EvalResult(
        id="E3",
        name="Out-of-Order State Machine",
        status=EvalStatus.PASS,
        severity=Severity.CRITICAL,
        duration_ms=elapsed,
        summary=f"Final state converged to `{final_status}`",
        evidence=evidence,
    )


async def run_e4_dispute_revocation(
    config: PayProofConfig,
    http: httpx.AsyncClient,
) -> EvalResult:
    """E4: Grant pro via invoice.paid, then send charge.dispute.created + customer.subscription.deleted."""
    t0 = time.perf_counter()
    webhook_url = config.stripe.effective_webhook_url
    uid = config.supabase.test_user_id
    m = config.supabase.schema_mapping

    await _reset_user_row(config, http, uid, plan="free", status="inactive", credits=0)

    now = int(time.time())
    events = [
        build_invoice_paid_event(uid, plan="pro", created=now),
        build_dispute_created_event(uid, created=now + 2),
        build_subscription_deleted_event(uid, created=now + 3),
    ]
    for ev in events:
        raw = serialize_event(ev)
        sig = sign_payload(raw, config.stripe.webhook_secret)
        await _post_webhook(http, webhook_url, raw, sig)

    if config.stripe.revocation_wait_seconds > 0:
        await asyncio.sleep(config.stripe.revocation_wait_seconds)

    row = await _get_user_row(config, http, uid)
    final_plan = str(row.get(m.plan_column, "missing"))
    final_status = str(row.get(m.status_column, "missing"))
    elapsed = int((time.perf_counter() - t0) * 1000)

    evidence = [
        f"1) invoice.paid granted `pro` to {m.user_id_column}={uid}",
        "2) Dispatched charge.dispute.created + customer.subscription.deleted",
        f"Final DB state: {m.plan_column}=`{final_plan}`, {m.status_column}=`{final_status}`",
    ]

    if final_plan in set(m.pro_plan_values):
        return EvalResult(
            id="E4",
            name="Dispute / Refund Revocation",
            status=EvalStatus.FAIL,
            severity=Severity.CRITICAL,
            duration_ms=elapsed,
            summary=f"CRITICAL: charge.dispute.created left {m.user_id_column}={uid} as `{final_plan}`",
            evidence=evidence,
            fix_snippet=(
                "// Explicitly revoke entitlements on dispute & cancellation webhooks\n"
                "case 'charge.dispute.created':\n"
                "case 'customer.subscription.deleted': {\n"
                "  const userId = event.data.object.metadata?.user_id;\n"
                "  await supabaseAdmin\n"
                f"    .from('{m.table_name}')\n"
                f"    .update({{ {m.plan_column}: 'free', {m.status_column}: 'canceled' }})\n"
                f"    .eq('{m.user_id_column}', userId);\n"
                "  break;\n"
                "}"
            ),
        )

    return EvalResult(
        id="E4",
        name="Dispute / Refund Revocation",
        status=EvalStatus.PASS,
        severity=Severity.CRITICAL,
        duration_ms=elapsed,
        summary=f"Entitlement revoked cleanly (`{final_plan}` / `{final_status}`)",
        evidence=evidence,
    )


async def run_e6_silent_200_drop(
    config: PayProofConfig,
    http: httpx.AsyncClient,
) -> EvalResult:
    """E6: Deliver valid signed payment_intent.succeeded and verify DB row actually mutated."""
    t0 = time.perf_counter()
    webhook_url = config.stripe.effective_webhook_url
    uid = config.supabase.test_user_id
    m = config.supabase.schema_mapping

    await _reset_user_row(config, http, uid, plan="free", status="inactive", credits=0)

    ev = {
        "id": f"evt_e6_{uuid.uuid4().hex[:10]}",
        "object": "event",
        "api_version": "2024-06-20",
        "created": int(time.time()) + 5,
        "type": "payment_intent.succeeded",
        "livemode": False,
        "data": {
            "object": {
                "id": f"pi_{uuid.uuid4().hex[:10]}",
                "object": "payment_intent",
                "amount_received": 4900,
                "currency": "usd",
                "status": "succeeded",
                "metadata": {
                    "user_id": uid,
                    "plan": "pro",
                    "credits": "500",
                },
            }
        },
    }
    raw = serialize_event(ev)
    sig = sign_payload(raw, config.stripe.webhook_secret)
    resp = await _post_webhook(http, webhook_url, raw, sig)

    row = await _get_user_row(config, http, uid)
    final_plan = str(row.get(m.plan_column, "missing"))
    final_status = str(row.get(m.status_column, "missing"))
    final_credits = int(row.get(m.credits_column, 0) or 0)
    elapsed = int((time.perf_counter() - t0) * 1000)

    mutated = (
        final_plan in set(m.pro_plan_values)
        or final_status in set(m.active_status_values)
        or final_credits > 0
    )

    evidence = [
        "Sent valid signed payment_intent.succeeded (plan=pro, credits=500)",
        f"Webhook HTTP response: {resp.status_code}",
        f"DB state after webhook: {m.plan_column}=`{final_plan}`, {m.status_column}=`{final_status}`, {m.credits_column}={final_credits}",
    ]

    if resp.status_code == 200 and not mutated:
        return EvalResult(
            id="E6",
            name="Silent 200-OK Drop Check",
            status=EvalStatus.FAIL,
            severity=Severity.CRITICAL,
            duration_ms=elapsed,
            summary="CRITICAL: webhook returned 200 OK, 0 DB rows updated (RLS blocked)",
            evidence=evidence,
            fix_snippet=(
                "// Always use SUPABASE_SERVICE_ROLE_KEY in webhooks & fail loud on 0 rows\n"
                "const { data, error } = await supabaseAdmin\n"
                f"  .from('{m.table_name}')\n"
                f"  .update({{ {m.plan_column}: 'pro', {m.status_column}: 'active' }})\n"
                f"  .eq('{m.user_id_column}', userId)\n"
                f"  .select('{m.user_id_column}');\n\n"
                "if (error || !data || data.length === 0) {\n"
                "  return new Response('DB update affected 0 rows', { status: 500 });\n"
                "}"
            ),
        )

    if resp.status_code != 200:
        return EvalResult(
            id="E6",
            name="Silent 200-OK Drop Check",
            status=EvalStatus.FAIL,
            severity=Severity.HIGH,
            duration_ms=elapsed,
            summary=f"Webhook rejected valid signed event with HTTP {resp.status_code}",
            evidence=evidence,
        )

    return EvalResult(
        id="E6",
        name="Silent 200-OK Drop Check",
        status=EvalStatus.PASS,
        severity=Severity.CRITICAL,
        duration_ms=elapsed,
        summary="200 OK verified against live DB row mutation",
        evidence=evidence,
    )


async def _insert_user_row(
    config: PayProofConfig,
    http: httpx.AsyncClient,
    user_id: str,
    *,
    plan: str = "free",
    status: str = "inactive",
    credits: int = 0,
    role: str = "user",
) -> httpx.Response:
    m = config.supabase.schema_mapping
    payload: dict[str, Any] = {
        m.user_id_column: user_id,
        m.plan_column: plan,
        m.status_column: status,
        m.credits_column: credits,
    }
    if m.role_column:
        payload[m.role_column] = role
    return await http.post(
        _table_url(config),
        json=payload,
        headers=_service_headers(config),
    )


async def _delete_user_row(
    config: PayProofConfig,
    http: httpx.AsyncClient,
    user_id: str,
) -> None:
    m = config.supabase.schema_mapping
    try:
        await http.delete(
            _table_url(config),
            params={m.user_id_column: f"eq.{user_id}"},
            headers=_service_headers(config),
        )
    except httpx.HTTPError:
        pass


async def run_e7_orphan_invoice_before_customer(
    config: PayProofConfig,
    http: httpx.AsyncClient,
) -> EvalResult:
    """E7 (2-phase): Send invoice.paid before customer row exists, then create row & replay same event_id."""
    t0 = time.perf_counter()
    webhook_url = config.stripe.effective_webhook_url
    m = config.supabase.schema_mapping
    expected = config.stripe.expected_credits_per_invoice
    orphan_uid = f"u_orphan_{uuid.uuid4().hex[:8]}"
    shared_evt_id = f"evt_e7_orphan_{uuid.uuid4().hex[:8]}"

    ev = build_invoice_paid_event(
        orphan_uid,
        event_id=shared_evt_id,
        credits=expected,
        plan="pro",
    )
    raw = serialize_event(ev)
    sig = sign_payload(raw, config.stripe.webhook_secret)

    evidence: list[str] = []
    try:
        # Phase 1: Deliver signed invoice.paid before customer row exists
        resp1 = await _post_webhook(http, webhook_url, raw, sig)
        row1 = await _get_user_row(config, http, orphan_uid)
        row1_exists = bool(row1)
        evidence.append(
            f"Phase 1: invoice.paid (event_id={shared_evt_id}) for missing `{orphan_uid}` -> HTTP {resp1.status_code} (row_exists={row1_exists})"
        )

        # Case A: Silent 200 OK drop on missing row
        if resp1.status_code == 200 and not row1_exists:
            elapsed = int((time.perf_counter() - t0) * 1000)
            return EvalResult(
                id="E7",
                name="Orphan Event Before Customer",
                status=EvalStatus.FAIL,
                severity=Severity.CRITICAL,
                duration_ms=elapsed,
                summary=(
                    f"CRITICAL: invoice.paid for missing `{orphan_uid}` returned 200 OK "
                    "with 0 rows updated (Stripe will never retry)"
                ),
                evidence=evidence,
                fix_snippet=(
                    "// Return 503 when UPDATE matches 0 rows (before recording event_id!) so Stripe retries\n"
                    "const { data, error } = await supabaseAdmin\n"
                    f"  .from('{m.table_name}')\n"
                    f"  .update({{ {m.plan_column}: 'pro', {m.status_column}: 'active' }})\n"
                    f"  .eq('{m.user_id_column}', userId)\n"
                    f"  .select('{m.user_id_column}');\n\n"
                    "if (error || !data || data.length === 0) {\n"
                    "  return new Response('Customer row not ready; retry later', { status: 503 });\n"
                    "}\n"
                    "// Only insert event_id into processed_stripe_events inside the same transaction after row exists"
                ),
            )

        # Case B: Handler returned 5xx (deliberate 503 retry OR unhandled 500 crash) -> run Phase 2!
        if resp1.status_code >= 500:
            ins_resp = await _insert_user_row(config, http, orphan_uid, plan="free", status="inactive", credits=0)
            evidence.append(f"Phase 2a: Inserted customer row `{orphan_uid}` -> HTTP {ins_resp.status_code}")

            sig2 = sign_payload(raw, config.stripe.webhook_secret)
            resp2 = await _post_webhook(http, webhook_url, raw, sig2)
            row2 = await _get_user_row(config, http, orphan_uid)
            landed_credits = int(row2.get(m.credits_column, 0) or 0)
            evidence.append(
                f"Phase 2b: Replayed same event_id={shared_evt_id} -> HTTP {resp2.status_code} ({m.credits_column}={landed_credits}, expected={expected})"
            )

            elapsed = int((time.perf_counter() - t0) * 1000)
            if resp2.status_code >= 500:
                return EvalResult(
                    id="E7",
                    name="Orphan Event Before Customer",
                    status=EvalStatus.FAIL,
                    severity=Severity.CRITICAL,
                    duration_ms=elapsed,
                    summary=(
                        f"CRITICAL: Phase 1 returned {resp1.status_code} and Phase 2 replay after "
                        f"creating `{orphan_uid}` STILL failed ({resp2.status_code}) — crashing handler"
                    ),
                    evidence=evidence,
                    fix_snippet=(
                        "// Ensure your handler only returns 503 when the customer row is missing,\n"
                        "// and cleanly applies the event once the row exists on Stripe retry."
                    ),
                )

            if landed_credits != expected:
                return EvalResult(
                    id="E7",
                    name="Orphan Event Before Customer",
                    status=EvalStatus.FAIL,
                    severity=Severity.CRITICAL,
                    duration_ms=elapsed,
                    summary=(
                        f"CRITICAL: Phase 2 replay returned {resp2.status_code} with "
                        f"{landed_credits} credits instead of {expected} (dedup poisoned or write dropped)"
                    ),
                    evidence=evidence,
                    fix_snippet=(
                        "-- Do NOT commit event_id into processed_stripe_events before confirming the customer row exists!\n"
                        "-- Roll back the transaction if 0 rows matched so Stripe's retry can succeed cleanly."
                    ),
                )

            return EvalResult(
                id="E7",
                name="Orphan Event Before Customer",
                status=EvalStatus.PASS,
                severity=Severity.CRITICAL,
                duration_ms=elapsed,
                summary=(
                    f"Phase 1 refused missing row ({resp1.status_code}); "
                    f"Phase 2 replay landed {expected} credits once"
                ),
                evidence=evidence,
            )

        # Case C: Handler upserted/staged the orphan row on Phase 1 -> verify idempotency on replay
        sig2 = sign_payload(raw, config.stripe.webhook_secret)
        resp2 = await _post_webhook(http, webhook_url, raw, sig2)
        row2 = await _get_user_row(config, http, orphan_uid)
        landed_credits = int(row2.get(m.credits_column, 0) or 0)
        evidence.append(
            f"Phase 2 (upsert replay): Replayed same event_id={shared_evt_id} -> HTTP {resp2.status_code} ({m.credits_column}={landed_credits})"
        )
        elapsed = int((time.perf_counter() - t0) * 1000)

        if landed_credits != expected:
            return EvalResult(
                id="E7",
                name="Orphan Event Before Customer",
                status=EvalStatus.FAIL,
                severity=Severity.CRITICAL,
                duration_ms=elapsed,
                summary=f"CRITICAL: Upsert replay landed {landed_credits} credits instead of {expected}",
                evidence=evidence,
            )

        return EvalResult(
            id="E7",
            name="Orphan Event Before Customer",
            status=EvalStatus.PASS,
            severity=Severity.CRITICAL,
            duration_ms=elapsed,
            summary=f"Safely upserted orphan row & replay landed {expected} credits once",
            evidence=evidence,
        )
    finally:
        await _delete_user_row(config, http, orphan_uid)


async def run_e8_checkout_email_mismatch(
    config: PayProofConfig,
    http: httpx.AsyncClient,
) -> EvalResult:
    """E8: Send checkout.session.completed where customer_email differs from auth email, but client_reference_id/metadata.user_id is valid."""
    t0 = time.perf_counter()
    webhook_url = config.stripe.effective_webhook_url
    uid = config.supabase.test_user_id
    m = config.supabase.schema_mapping

    await _reset_user_row(config, http, uid, plan="free", status="inactive", credits=0)

    alt_email = f"alt-billing-{uuid.uuid4().hex[:6]}@different-domain.example"
    ev = build_checkout_completed_event(
        uid,
        status="complete",
        payment_status="paid",
        plan="pro",
        customer_email=alt_email,
        created=int(time.time()) + 15,
    )
    raw = serialize_event(ev)
    sig = sign_payload(raw, config.stripe.webhook_secret)
    resp = await _post_webhook(http, webhook_url, raw, sig)

    row = await _get_user_row(config, http, uid)
    final_plan = str(row.get(m.plan_column, "missing"))
    final_status = str(row.get(m.status_column, "missing"))
    elapsed = int((time.perf_counter() - t0) * 1000)

    upgraded = (
        final_plan in set(m.pro_plan_values)
        or final_status in set(m.active_status_values)
    )
    evidence = [
        f"Sent paid checkout.session.completed with {m.user_id_column}=`{uid}` and mismatched customer_email=`{alt_email}`",
        f"Webhook HTTP response: {resp.status_code}",
        f"DB state after webhook: {m.plan_column}=`{final_plan}`, {m.status_column}=`{final_status}`",
    ]

    if resp.status_code == 200 and not upgraded:
        return EvalResult(
            id="E8",
            name="Checkout Email Mismatch",
            status=EvalStatus.FAIL,
            severity=Severity.CRITICAL,
            duration_ms=elapsed,
            summary=(
                "CRITICAL: checkout.session.completed with mismatched customer_email "
                "returned 200 OK, 0 rows updated (matched by email instead of user_id)"
            ),
            evidence=evidence,
            fix_snippet=(
                "// Never match checkout.session.completed on customer_email — users often pay\n"
                "// with a different billing email (e.g. Apple Pay / company card).\n"
                "// Always pass & match on stable client_reference_id or metadata.user_id:\n"
                "const userId = session.client_reference_id ?? session.metadata?.user_id;\n"
                "if (!userId) return new Response('Missing user_id', { status: 400 });\n\n"
                "const { data, error } = await supabaseAdmin\n"
                f"  .from('{m.table_name}')\n"
                f"  .update({{ {m.plan_column}: 'pro', {m.status_column}: 'active' }})\n"
                f"  .eq('{m.user_id_column}', userId)\n"
                f"  .select('{m.user_id_column}');\n"
                "if (error || !data?.length) return new Response('Row not updated', { status: 503 });"
            ),
        )

    if resp.status_code != 200:
        return EvalResult(
            id="E8",
            name="Checkout Email Mismatch",
            status=EvalStatus.FAIL,
            severity=Severity.HIGH,
            duration_ms=elapsed,
            summary=f"Webhook failed valid email-mismatch checkout with HTTP {resp.status_code}",
            evidence=evidence,
        )

    return EvalResult(
        id="E8",
        name="Checkout Email Mismatch",
        status=EvalStatus.PASS,
        severity=Severity.CRITICAL,
        duration_ms=elapsed,
        summary="Matched stable client_reference_id/metadata.user_id despite different checkout email",
        evidence=evidence,
    )
