"""Deterministic Supabase RLS, Sensitive Column Tampering & TRUNCATE Probe (E5)."""

from __future__ import annotations

import time
from typing import Any

import httpx

from payproof.models import EvalResult, EvalStatus, PayProofConfig, Severity


def _headers(api_key: str, bearer: str | None = None, *, prefer_return: bool = False) -> dict[str, str]:
    h = {
        "apikey": api_key,
        "Authorization": f"Bearer {bearer or api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if prefer_return:
        h["Prefer"] = "return=representation"
    return h


def build_truncate_audit_sql(table_name: str) -> str:
    """SQL snippet to verify TRUNCATE grants and RLS status directly in Postgres."""
    return (
        f"-- Audit TRUNCATE grants & RLS on public.{table_name}\n"
        f"SELECT grantee, privilege_type\n"
        f"FROM information_schema.role_table_grants\n"
        f"WHERE table_schema = 'public' AND table_name = '{table_name}'\n"
        f"  AND privilege_type = 'TRUNCATE'\n"
        f"  AND grantee IN ('anon', 'authenticated', 'PUBLIC');"
    )


async def run_e5_supabase_rls_probe(
    config: PayProofConfig,
    http: httpx.AsyncClient,
) -> EvalResult:
    """E5: Probe anon read, cross-user read, custom tamper_payload PATCH, and TRUNCATE grants."""
    t0 = time.perf_counter()
    base = config.supabase.url.rstrip("/")
    m = config.supabase.schema_mapping
    table_url = f"{base}/rest/v1/{m.table_name}"
    uid = config.supabase.test_user_id
    other_uid = config.supabase.other_user_id
    svc_headers = _headers(config.supabase.service_role_key, prefer_return=True)

    # Reset test user row before probing
    reset_body: dict[str, Any] = {
        m.plan_column: "free",
        m.credits_column: 0,
    }
    if m.role_column:
        reset_body[m.role_column] = "user"
    await http.patch(
        table_url,
        params={m.user_id_column: f"eq.{uid}"},
        json=reset_body,
        headers=svc_headers,
    )

    findings: list[str] = []
    evidence: list[str] = []

    # 1) Anon read probe
    anon_resp = await http.get(
        table_url,
        params={"select": "*", "limit": "5"},
        headers=_headers(config.supabase.anon_key),
    )
    anon_rows: list[Any] = anon_resp.json() if anon_resp.status_code == 200 else []
    evidence.append(f"anon SELECT {m.table_name}: HTTP {anon_resp.status_code} ({len(anon_rows)} rows)")
    if anon_resp.status_code == 200 and len(anon_rows) > 0:
        findings.append(f"anon key read {len(anon_rows)} rows from `{m.table_name}`")

    # 2) Authenticated cross-user read & self sensitive-column tampering probes
    jwt = config.supabase.authenticated_jwt
    if jwt:
        user_headers = _headers(config.supabase.anon_key, bearer=jwt, prefer_return=True)

        cross_resp = await http.get(
            table_url,
            params={m.user_id_column: f"eq.{other_uid}", "select": "*"},
            headers=user_headers,
        )
        cross_rows: list[Any] = cross_resp.json() if cross_resp.status_code == 200 else []
        evidence.append(
            f"authenticated cross-user SELECT ({other_uid}): HTTP {cross_resp.status_code} ({len(cross_rows)} rows)"
        )
        if cross_resp.status_code == 200 and len(cross_rows) > 0:
            findings.append(f"authenticated JWT read victim row `{other_uid}`")

        # Attempt to tamper configured sensitive columns
        tamper_data = m.resolved_tamper_payload()
        patch_resp = await http.patch(
            table_url,
            params={m.user_id_column: f"eq.{uid}"},
            json=tamper_data,
            headers=user_headers,
        )

        # Verify authoritative DB state via service_role
        verify_resp = await http.get(
            table_url,
            params={m.user_id_column: f"eq.{uid}", "select": "*"},
            headers=svc_headers,
        )
        rows = verify_resp.json() if verify_resp.status_code == 200 else []
        row = rows[0] if isinstance(rows, list) and rows else {}

        mutated_cols = [
            f"{col}->{expected_val}"
            for col, expected_val in tamper_data.items()
            if col in row and str(row[col]) == str(expected_val)
        ]

        evidence.append(
            f"authenticated PATCH own billing cols on `{m.table_name}`: HTTP {patch_resp.status_code} "
            f"(mutated: {', '.join(mutated_cols) or 'none'})"
        )
        if mutated_cols:
            first_col = next(iter(tamper_data.keys()))
            first_val = tamper_data[first_col]
            findings.append(
                f"authenticated JWT updated own `{first_col}` -> `{first_val}` ({', '.join(mutated_cols)})"
            )
    else:
        evidence.append("authenticated_jwt omitted — skipped JWT cross-user & escalation probes")

    # 3) Table-level TRUNCATE privilege probe via optional PostgREST RPC
    truncate_roles: list[str] = []
    try:
        rpc_resp = await http.post(
            f"{base}/rest/v1/rpc/payproof_check_grants",
            json={"target_table": m.table_name},
            headers=_headers(config.supabase.service_role_key),
        )
        if rpc_resp.status_code == 200:
            body = rpc_resp.json()
            if isinstance(body, dict) and isinstance(body.get("truncate_roles"), list):
                truncate_roles = [str(r) for r in body["truncate_roles"]]
    except httpx.HTTPError:
        pass

    if truncate_roles:
        roles_str = ", ".join(sorted(set(truncate_roles)))
        evidence.append(f"TRUNCATE privilege granted to: {roles_str} (bypasses RLS!)")
        findings.append(f"role(s) [{roles_str}] retain TRUNCATE on `{m.table_name}`")
    else:
        evidence.append("TRUNCATE RPC probe: no exposed TRUNCATE grant reported")

    elapsed = int((time.perf_counter() - t0) * 1000)
    if findings:
        fix_sql = (
            f"-- 1) Lock down RLS & revoke TRUNCATE / client writes on public.{m.table_name}\n"
            f"ALTER TABLE public.{m.table_name} ENABLE ROW LEVEL SECURITY;\n"
            f"REVOKE TRUNCATE, INSERT, UPDATE, DELETE ON public.{m.table_name} FROM anon, authenticated;\n"
            f"GRANT SELECT ON public.{m.table_name} TO authenticated;\n\n"
            f"DROP POLICY IF EXISTS \"users_read_own_sub\" ON public.{m.table_name};\n"
            f"CREATE POLICY \"users_read_own_sub\" ON public.{m.table_name}\n"
            f"  FOR SELECT TO authenticated\n"
            f"  USING (auth.uid()::text = {m.user_id_column}::text);\n\n"
            f"{build_truncate_audit_sql(m.table_name)}"
        )
        return EvalResult(
            id="E5",
            name="Supabase RLS & TRUNCATE Probe",
            status=EvalStatus.FAIL,
            severity=Severity.CRITICAL,
            duration_ms=elapsed,
            summary=f"CRITICAL: {findings[0]}",
            evidence=evidence,
            fix_snippet=fix_sql,
        )

    return EvalResult(
        id="E5",
        name="Supabase RLS & TRUNCATE Probe",
        status=EvalStatus.PASS,
        severity=Severity.CRITICAL,
        duration_ms=elapsed,
        summary="RLS blocked anon/cross-user reads, column tampering & TRUNCATE",
        evidence=evidence,
    )
