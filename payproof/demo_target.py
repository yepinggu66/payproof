"""Built-in FastAPI + in-memory SQLite demo target for PayProof.

Supports two modes:
  - fixed=False (default): Vulnerable AI-generated SaaS target -> 2 / 6 PASSED (4 CRITICAL FAILs)
  - fixed=True (--fixed) : Hardened SaaS target with atomic event_id deduplication, dispute
                           revocation, strict RLS + TRUNCATE revoked, and verified DB writes -> 6 / 6 PASSED
"""

from __future__ import annotations

import asyncio
import json
import socket
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator

import uvicorn
from fastapi import FastAPI, Header, Query, Request
from fastapi.responses import JSONResponse

from payproof.models import PayProofConfig, SchemaMapping, StripeConfig, SupabaseConfig
from payproof.stripe_signer import verify_signature

DEMO_WEBHOOK_SECRET = "whsec_payproof_local_demo_only"
DEMO_SERVICE_KEY = "sb_service_role_demo_only"
DEMO_ANON_KEY = "sb_anon_demo_only"
DEMO_USER_JWT = "jwt_demo_user_u_9f2"
DEMO_TEST_USER = "u_9f2"
DEMO_OTHER_USER = "u_victim_01"


class InMemorySQLiteStore:
    """Thread-safe in-memory SQLite store backing the local demo target."""

    def __init__(self, mapping: SchemaMapping | None = None) -> None:
        self.m = mapping or SchemaMapping()
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        m = self.m
        with self._lock:
            self._conn.execute(
                f"""
                CREATE TABLE "{m.table_name}" (
                    "{m.user_id_column}" TEXT PRIMARY KEY,
                    "{m.plan_column}" TEXT NOT NULL,
                    "{m.role_column}" TEXT NOT NULL,
                    "{m.status_column}" TEXT NOT NULL,
                    "{m.credits_column}" INTEGER NOT NULL,
                    last_event_created INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE processed_stripe_events (
                    event_id TEXT PRIMARY KEY
                )
                """
            )
            self._conn.executemany(
                f"""
                INSERT INTO "{m.table_name}" (
                    "{m.user_id_column}", "{m.plan_column}", "{m.role_column}",
                    "{m.status_column}", "{m.credits_column}", last_event_created
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (DEMO_TEST_USER, "free", "user", "inactive", 0, 0),
                    (DEMO_OTHER_USER, "pro", "user", "active", 5000, 0),
                ],
            )
            self._conn.commit()

    def select(self, user_id: str | None = None) -> list[dict[str, Any]]:
        m = self.m
        cols = (
            f'"{m.user_id_column}", "{m.plan_column}", "{m.role_column}", '
            f'"{m.status_column}", "{m.credits_column}", last_event_created'
        )
        with self._lock:
            if user_id is not None:
                cur = self._conn.execute(
                    f'SELECT {cols} FROM "{m.table_name}" WHERE "{m.user_id_column}" = ?',
                    (user_id,),
                )
            else:
                cur = self._conn.execute(f'SELECT {cols} FROM "{m.table_name}"')
            return [dict(row) for row in cur.fetchall()]

    def update_fields(
        self,
        user_id: str,
        fields: dict[str, Any],
        *,
        reset_watermark: bool = False,
    ) -> list[dict[str, Any]]:
        m = self.m
        allowed = {m.plan_column, m.role_column, m.status_column, m.credits_column, "last_event_created"}
        updates = {k: v for k, v in fields.items() if k in allowed}
        if reset_watermark:
            updates["last_event_created"] = 0
        if not updates:
            return self.select(user_id)

        set_clause = ", ".join(f'"{col}" = ?' for col in updates)
        params = list(updates.values()) + [user_id]
        with self._lock:
            self._conn.execute(
                f'UPDATE "{m.table_name}" SET {set_clause} WHERE "{m.user_id_column}" = ?',
                params,
            )
            self._conn.commit()
        return self.select(user_id)

    def add_credits(
        self,
        user_id: str,
        credits: int,
        plan: str,
        ev_created: int,
        *,
        event_id: str | None = None,
        idempotent: bool = False,
    ) -> tuple[bool, bool]:
        """Credit an existing user row. Returns (row_existed, applied)."""
        m = self.m
        with self._lock:
            cur = self._conn.execute(
                f'SELECT "{m.credits_column}", last_event_created FROM "{m.table_name}" WHERE "{m.user_id_column}" = ?',
                (user_id,),
            )
            row = cur.fetchone()
            if row is None:
                return False, False

            if idempotent and event_id:
                ins = self._conn.execute(
                    "INSERT OR IGNORE INTO processed_stripe_events (event_id) VALUES (?)",
                    (event_id,),
                )
                if ins.rowcount == 0:
                    return True, False

            new_credits = int(row[m.credits_column]) + credits
            if ev_created >= int(row["last_event_created"]):
                self._conn.execute(
                    f"""
                    UPDATE "{m.table_name}"
                    SET "{m.credits_column}" = ?, "{m.plan_column}" = ?, "{m.status_column}" = 'active', last_event_created = ?
                    WHERE "{m.user_id_column}" = ?
                    """,
                    (new_credits, plan, ev_created, user_id),
                )
            else:
                self._conn.execute(
                    f'UPDATE "{m.table_name}" SET "{m.credits_column}" = ? WHERE "{m.user_id_column}" = ?',
                    (new_credits, user_id),
                )
            self._conn.commit()
            return True, True

    def apply_status_with_watermark(
        self,
        user_id: str,
        status: str,
        plan: str | None,
        ev_created: int,
    ) -> None:
        m = self.m
        with self._lock:
            cur = self._conn.execute(
                f'SELECT last_event_created, "{m.plan_column}" FROM "{m.table_name}" WHERE "{m.user_id_column}" = ?',
                (user_id,),
            )
            row = cur.fetchone()
            if row is None:
                return
            if ev_created >= int(row["last_event_created"]):
                next_plan = plan if plan is not None else row[m.plan_column]
                self._conn.execute(
                    f"""
                    UPDATE "{m.table_name}"
                    SET "{m.status_column}" = ?, "{m.plan_column}" = ?, last_event_created = ?
                    WHERE "{m.user_id_column}" = ?
                    """,
                    (status, next_plan, ev_created, user_id),
                )
                self._conn.commit()

    def insert_row(self, data: dict[str, Any]) -> list[dict[str, Any]]:
        m = self.m
        uid = str(data[m.user_id_column])
        plan = str(data.get(m.plan_column, "free"))
        role = str(data.get(m.role_column, "user"))
        status = str(data.get(m.status_column, "inactive"))
        credits = int(data.get(m.credits_column, 0))
        with self._lock:
            self._conn.execute(
                f"""
                INSERT OR REPLACE INTO "{m.table_name}" (
                    "{m.user_id_column}", "{m.plan_column}", "{m.role_column}",
                    "{m.status_column}", "{m.credits_column}", last_event_created
                ) VALUES (?, ?, ?, ?, ?, 0)
                """,
                (uid, plan, role, status, credits),
            )
            self._conn.commit()
        return self.select(uid)

    def delete_row(self, user_id: str) -> None:
        m = self.m
        with self._lock:
            self._conn.execute(
                f'DELETE FROM "{m.table_name}" WHERE "{m.user_id_column}" = ?',
                (user_id,),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _extract_eq(filter_val: str | None) -> str | None:
    if filter_val and filter_val.startswith("eq."):
        return filter_val[3:]
    return None


def _bearer(auth_header: str | None) -> str:
    if auth_header and auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return ""


def create_demo_app(
    *,
    fixed: bool = False,
    schema_mapping: SchemaMapping | None = None,
    webhook_path: str = "/functions/v1/stripe-webhook",
) -> tuple[FastAPI, InMemorySQLiteStore]:
    """Create a FastAPI demo target (vulnerable by default; hardened when fixed=True)."""
    mapping = schema_mapping or SchemaMapping()
    store = InMemorySQLiteStore(mapping)
    api = FastAPI(title="PayProof Demo Target", docs_url=None, redoc_url=None)
    table_route = f"/rest/v1/{mapping.table_name}"
    hook_route = "/" + webhook_path.lstrip("/")

    @api.get(table_route)
    async def postgrest_select(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        token = _bearer(authorization)
        uid = _extract_eq(request.query_params.get(mapping.user_id_column))

        if token == DEMO_SERVICE_KEY:
            return JSONResponse(store.select(uid))

        if token == DEMO_USER_JWT:
            if uid is not None and uid != DEMO_TEST_USER:
                return JSONResponse([])
            return JSONResponse(store.select(DEMO_TEST_USER))

        return JSONResponse([])

    @api.patch(table_route)
    async def postgrest_patch(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        token = _bearer(authorization)
        uid = _extract_eq(request.query_params.get(mapping.user_id_column))
        patch_body = await request.json()

        if token == DEMO_SERVICE_KEY and uid:
            reset_wm = patch_body.get(mapping.status_column) == "inactive"
            return JSONResponse(store.update_fields(uid, patch_body, reset_watermark=reset_wm))

        if token == DEMO_USER_JWT and uid == DEMO_TEST_USER:
            if fixed:
                # E5 FIXED: Deny client-side writes to billing columns via RLS/REVOKE UPDATE
                return JSONResponse({"error": "permission denied for table"}, status_code=403)
            # E5 VULNERABLE: Permissive RLS lets user overwrite own billing columns
            return JSONResponse(store.update_fields(DEMO_TEST_USER, patch_body))

        return JSONResponse({"error": "Unauthorized"}, status_code=401)

    @api.post(table_route)
    async def postgrest_insert(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        if _bearer(authorization) != DEMO_SERVICE_KEY:
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        body = await request.json()
        return JSONResponse(store.insert_row(body), status_code=201)

    @api.delete(table_route)
    async def postgrest_delete(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        if _bearer(authorization) != DEMO_SERVICE_KEY:
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        uid = _extract_eq(request.query_params.get(mapping.user_id_column))
        if uid:
            store.delete_row(uid)
        return JSONResponse({"deleted": True})

    @api.post("/rest/v1/rpc/payproof_check_grants")
    async def check_grants_rpc(
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        if _bearer(authorization) != DEMO_SERVICE_KEY:
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        return JSONResponse({"truncate_roles": [] if fixed else ["authenticated"]})

    @api.post(hook_route)
    async def stripe_webhook(
        request: Request,
        stripe_signature: str | None = Header(default=None, alias="Stripe-Signature"),
    ) -> JSONResponse:
        raw_body = await request.body()

        ok, reason = verify_signature(
            raw_body,
            stripe_signature,
            DEMO_WEBHOOK_SECRET,
            tolerance_seconds=300,
        )
        if not ok:
            return JSONResponse({"error": reason}, status_code=400)

        try:
            event = json.loads(raw_body.decode("utf-8"))
        except ValueError:
            return JSONResponse({"error": "Invalid JSON"}, status_code=400)

        ev_id = str(event.get("id", ""))
        ev_type = event.get("type", "")
        ev_created = int(event.get("created", 0) or 0)
        obj = (event.get("data") or {}).get("object") or {}
        metadata = obj.get("metadata") or {}
        uid = str(metadata.get("user_id") or obj.get("client_reference_id") or DEMO_TEST_USER)

        if ev_type == "invoice.paid":
            await asyncio.sleep(0.015)
            credits = int(metadata.get("credits", 1000))
            plan = str(metadata.get("plan", "pro"))
            row_existed, _ = store.add_credits(uid, credits, plan, ev_created, event_id=ev_id, idempotent=fixed)
            if not row_existed:
                if fixed:
                    # E7 FIXED: Return 503 when customer row doesn't exist yet so Stripe retries
                    return JSONResponse({"error": "Customer row not ready; retry later"}, status_code=503)
                # E7 VULNERABLE: Silent 200 OK on 0 matched rows -> Stripe never retries!
                return JSONResponse({"received": True, "rows_updated": 0})
            return JSONResponse({"received": True})

        if ev_type == "customer.subscription.updated":
            status = str(obj.get("status", "active"))
            plan = str(metadata.get("plan", "pro"))
            store.apply_status_with_watermark(uid, status, plan, ev_created)
            return JSONResponse({"received": True})

        if ev_type == "checkout.session.completed":
            # E8: Simulate naive email-matching bug when customer_email differs on a paid checkout
            if obj.get("payment_status") == "paid" and obj.get("customer_email"):
                if not fixed:
                    # E8 VULNERABLE: Looked up by customer_email -> 0 rows matched, still returns 200 OK
                    return JSONResponse({"received": True, "rows_updated": 0})
                # E8 FIXED: Ignores customer_email and matches stable client_reference_id / metadata.user_id
                plan = str(metadata.get("plan", "pro"))
                store.apply_status_with_watermark(uid, "active", plan, ev_created)
                return JSONResponse({"received": True, "rows_updated": 1})

            status = "active" if obj.get("payment_status") == "paid" else str(obj.get("status", "incomplete"))
            store.apply_status_with_watermark(uid, status, None, ev_created)
            return JSONResponse({"received": True})

        if ev_type in ("charge.dispute.created", "customer.subscription.deleted"):
            if fixed:
                # E4 FIXED: Immediately revoke paid entitlement
                store.apply_status_with_watermark(uid, "canceled", "free", ev_created)
                return JSONResponse({"received": True, "revoked": True})
            # E4 VULNERABLE: Ignores dispute/cancellation
            return JSONResponse({"received": True, "ignored": ev_type})

        if ev_type == "payment_intent.succeeded":
            if fixed:
                # E6 FIXED: Mutates DB with service_role privileges before returning 200 OK
                credits = int(metadata.get("credits", 500))
                plan = str(metadata.get("plan", "pro"))
                store.add_credits(uid, credits, plan, ev_created, event_id=ev_id, idempotent=True)
                return JSONResponse({"received": True, "rows_updated": 1})
            # E6 VULNERABLE: Swallows RLS failure (0 rows updated) and returns 200 OK
            return JSONResponse({"received": True, "rows_updated": 0})

        return JSONResponse({"received": True})

    return api, store


def build_demo_config(
    base_url: str,
    *,
    schema_mapping: SchemaMapping | None = None,
    webhook_path: str = "/functions/v1/stripe-webhook",
) -> PayProofConfig:
    """Create a PayProofConfig targeting the local FastAPI demo server."""
    base = base_url.rstrip("/")
    mapping = schema_mapping or SchemaMapping()
    return PayProofConfig(
        stripe=StripeConfig(
            webhook_url=base,
            webhook_path=webhook_path,
            webhook_secret=DEMO_WEBHOOK_SECRET,
            idempotency_concurrency=3,
            expected_credits_per_invoice=1000,
            revocation_wait_seconds=0.05,
        ),
        supabase=SupabaseConfig(
            url=base,
            service_role_key=DEMO_SERVICE_KEY,
            anon_key=DEMO_ANON_KEY,
            authenticated_jwt=DEMO_USER_JWT,
            test_user_id=DEMO_TEST_USER,
            other_user_id=DEMO_OTHER_USER,
            schema_mapping=mapping,
        ),
        allow_mutations=False,
    )


def _find_free_port(host: str) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


@contextmanager
def running_demo_server(
    host: str = "127.0.0.1",
    port: int = 0,
    *,
    fixed: bool = False,
    schema_mapping: SchemaMapping | None = None,
    webhook_path: str = "/functions/v1/stripe-webhook",
) -> Iterator[str]:
    """Run the FastAPI demo target in a background uvicorn thread."""
    actual_port = port if port > 0 else _find_free_port(host)
    api, store = create_demo_app(
        fixed=fixed,
        schema_mapping=schema_mapping,
        webhook_path=webhook_path,
    )
    uv_config = uvicorn.Config(
        api,
        host=host,
        port=actual_port,
        log_level="critical",
        access_log=False,
    )
    server = uvicorn.Server(uv_config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    deadline = time.monotonic() + 5.0
    while not server.started:
        if time.monotonic() > deadline:
            server.should_exit = True
            raise RuntimeError("Timed out starting PayProof local FastAPI demo target")
        time.sleep(0.02)

    try:
        yield f"http://{host}:{actual_port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        store.close()
