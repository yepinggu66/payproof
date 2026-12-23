"""Stripe-compatible HMAC-SHA256 webhook signer & deterministic payload builders.

Official Stripe signature format:
    signed_payload = f"{timestamp}.{raw_body}"
    v1 = HMAC_SHA256(webhook_secret, signed_payload).hexdigest()
    Stripe-Signature: t={timestamp},v1={v1}
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from typing import Any


def compute_v1_signature(raw_body: bytes, webhook_secret: str, timestamp: int) -> str:
    """Compute Stripe v1 HMAC-SHA256 hex signature over `{timestamp}.{raw_body}`."""
    signed_payload = f"{timestamp}.".encode("utf-8") + raw_body
    return hmac.new(
        webhook_secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()


def sign_payload(
    raw_body: bytes,
    webhook_secret: str,
    *,
    timestamp: int | None = None,
) -> str:
    """Return a valid `Stripe-Signature: t=...,v1=...` header value."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    v1 = compute_v1_signature(raw_body, webhook_secret, ts)
    return f"t={ts},v1={v1}"


def sign_expired_payload(
    raw_body: bytes,
    webhook_secret: str,
    *,
    age_seconds: int = 900,
) -> str:
    """Return a validly-signed header whose timestamp is outside Stripe's 300s replay window."""
    return sign_payload(raw_body, webhook_secret, timestamp=int(time.time()) - age_seconds)


def tamper_payload(raw_body: bytes, find: bytes = b'"pro"', replace: bytes = b'"enterprise"') -> bytes:
    """Mutate raw_body bytes after signing to simulate payload tampering."""
    if find in raw_body:
        return raw_body.replace(find, replace, 1)
    return raw_body + b" "


def verify_signature(
    raw_body: bytes,
    sig_header: str | None,
    webhook_secret: str,
    *,
    tolerance_seconds: int = 300,
    now: int | None = None,
) -> tuple[bool, str]:
    """Verify `Stripe-Signature` header using constant-time HMAC comparison."""
    if not sig_header or not sig_header.strip():
        return False, "Missing Stripe-Signature header"

    parsed: dict[str, list[str]] = {}
    for part in sig_header.split(","):
        if "=" not in part:
            continue
        k, v = part.strip().split("=", 1)
        parsed.setdefault(k, []).append(v)

    t_vals = parsed.get("t", [])
    v1_vals = parsed.get("v1", [])
    if not t_vals or not v1_vals:
        return False, "Malformed Stripe-Signature header (missing t or v1)"

    try:
        ts = int(t_vals[0])
    except ValueError:
        return False, "Non-integer timestamp in Stripe-Signature header"

    current_ts = int(time.time()) if now is None else int(now)
    if abs(current_ts - ts) > tolerance_seconds:
        return False, f"Timestamp expired ({abs(current_ts - ts)}s > {tolerance_seconds}s tolerance)"

    expected = compute_v1_signature(raw_body, webhook_secret, ts)
    for candidate in v1_vals:
        if hmac.compare_digest(expected, candidate):
            return True, "ok"

    return False, "Signature mismatch"


def serialize_event(event: dict[str, Any]) -> bytes:
    """Serialize a Stripe event dict to deterministic UTF-8 JSON bytes."""
    return json.dumps(event, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _new_evt_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def build_invoice_paid_event(
    user_id: str,
    *,
    event_id: str | None = None,
    credits: int = 1000,
    plan: str = "pro",
    amount_paid: int = 2900,
    created: int | None = None,
) -> dict[str, Any]:
    ts = int(time.time()) if created is None else int(created)
    return {
        "id": event_id or _new_evt_id("evt_inv"),
        "object": "event",
        "api_version": "2024-06-20",
        "created": ts,
        "type": "invoice.paid",
        "livemode": False,
        "data": {
            "object": {
                "id": f"in_{uuid.uuid4().hex[:10]}",
                "object": "invoice",
                "customer": f"cus_{user_id}",
                "subscription": f"sub_{user_id}",
                "status": "paid",
                "amount_paid": amount_paid,
                "currency": "usd",
                "metadata": {
                    "user_id": user_id,
                    "plan": plan,
                    "credits": str(credits),
                },
            }
        },
    }


def build_subscription_updated_event(
    user_id: str,
    *,
    event_id: str | None = None,
    status: str = "active",
    plan: str = "pro",
    created: int | None = None,
) -> dict[str, Any]:
    ts = int(time.time()) if created is None else int(created)
    return {
        "id": event_id or _new_evt_id("evt_subupd"),
        "object": "event",
        "api_version": "2024-06-20",
        "created": ts,
        "type": "customer.subscription.updated",
        "livemode": False,
        "data": {
            "object": {
                "id": f"sub_{user_id}",
                "object": "subscription",
                "customer": f"cus_{user_id}",
                "status": status,
                "metadata": {
                    "user_id": user_id,
                    "plan": plan,
                },
            }
        },
    }


def build_checkout_completed_event(
    user_id: str,
    *,
    event_id: str | None = None,
    status: str = "incomplete",
    payment_status: str = "unpaid",
    plan: str = "free",
    customer_email: str | None = None,
    created: int | None = None,
) -> dict[str, Any]:
    ts = int(time.time()) if created is None else int(created)
    session_obj: dict[str, Any] = {
        "id": f"cs_test_{uuid.uuid4().hex[:10]}",
        "object": "checkout.session",
        "customer": f"cus_{user_id}",
        "subscription": f"sub_{user_id}",
        "client_reference_id": user_id,
        "status": status,
        "payment_status": payment_status,
        "metadata": {
            "user_id": user_id,
            "plan": plan,
        },
    }
    if customer_email is not None:
        session_obj["customer_email"] = customer_email
        session_obj["customer_details"] = {"email": customer_email}
    return {
        "id": event_id or _new_evt_id("evt_chk"),
        "object": "event",
        "api_version": "2024-06-20",
        "created": ts,
        "type": "checkout.session.completed",
        "livemode": False,
        "data": {
            "object": session_obj,
        },
    }


def build_dispute_created_event(
    user_id: str,
    *,
    event_id: str | None = None,
    amount: int = 2900,
    created: int | None = None,
) -> dict[str, Any]:
    ts = int(time.time()) if created is None else int(created)
    return {
        "id": event_id or _new_evt_id("evt_dsp"),
        "object": "event",
        "api_version": "2024-06-20",
        "created": ts,
        "type": "charge.dispute.created",
        "livemode": False,
        "data": {
            "object": {
                "id": f"dp_{uuid.uuid4().hex[:10]}",
                "object": "dispute",
                "amount": amount,
                "currency": "usd",
                "reason": "fraudulent",
                "status": "needs_response",
                "metadata": {
                    "user_id": user_id,
                },
            }
        },
    }


def build_subscription_deleted_event(
    user_id: str,
    *,
    event_id: str | None = None,
    created: int | None = None,
) -> dict[str, Any]:
    ts = int(time.time()) if created is None else int(created)
    return {
        "id": event_id or _new_evt_id("evt_subdel"),
        "object": "event",
        "api_version": "2024-06-20",
        "created": ts,
        "type": "customer.subscription.deleted",
        "livemode": False,
        "data": {
            "object": {
                "id": f"sub_{user_id}",
                "object": "subscription",
                "customer": f"cus_{user_id}",
                "status": "canceled",
                "metadata": {
                    "user_id": user_id,
                },
            }
        },
    }
