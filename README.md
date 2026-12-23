# PayProof

**Deterministic chaos & security evals for Stripe + Supabase. Catch silent billing leaks and broken RLS policies before production.**

[![CI](https://img.shields.io/badge/evals-deterministic-2ea043?style=flat-square)](#what-payproof-tests)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776ab?style=flat-square)](#30-second-demo-no-api-keys-needed)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](#license)

> The scariest bug in modern SaaS isn't a `500` crash. It's a Stripe webhook returning `200 OK` while silently updating `0` rows in Supabase — or an RLS policy that lets any authenticated user `PATCH` their own `plan` to `enterprise`.

Static linters and AI code reviews routinely miss these bugs because they depend on **runtime concurrency, webhook state machines, and live PostgREST/Postgres privileges**. **PayProof** signs real `Stripe-Signature` (`t=...,v1=...`) payloads locally and runs 6 deterministic production failure drills in under 1 second.

```text
$ python -m payproof demo

PayProof v0.1.0 — Deterministic Billing & RLS Eval Engine
Target Webhook : http://127.0.0.1:6670/functions/v1/stripe-webhook
Target Supabase: http://127.0.0.1:6670 (table: public.subscriptions)

[PASS] E1 Signature & Replay Guard       (69ms)   Rejected tampered, expired & forged payloads (4xx)
[FAIL] E2 Idempotency Event Storm        (38ms)   CRITICAL: 3x duplicate invoice.paid credited 3000 instead of 1000
[PASS] E3 Out-of-Order State Machine     (8ms)    Final state converged to `active`
[FAIL] E4 Dispute / Refund Revocation    (98ms)   CRITICAL: charge.dispute.created left user_id=u_9f2 as `pro`
[FAIL] E5 Supabase RLS & TRUNCATE Probe  (14ms)   CRITICAL: authenticated JWT updated own `plan` -> `enterprise`
[FAIL] E6 Silent 200-OK Drop Check       (6ms)    CRITICAL: webhook returned 200 OK, 0 DB rows updated (RLS blocked)

EVAL SCORE: 2 / 6 PASSED  |  4 CRITICAL RISKS FOUND
HTML Audit Report exported -> ./payproof_report_20261221.html
```

---

## 30-Second Demo (No API Keys Needed)

PayProof ships with a built-in deliberately vulnerable local FastAPI target (and a fixed reference mode) so you can see all 6 runtime drills immediately:

```bash
git clone https://github.com/yepinggu66/payproof.git
cd payproof
python -m venv .venv

# Windows PowerShell
.\.venv\Scripts\Activate.ps1
# macOS / Linux
# source .venv/bin/activate

pip install -r requirements.txt

# 1. Watch PayProof catch 4 critical billing & RLS failures
python -m payproof demo

# 2. Watch all 6 drills pass against the hardened target
python -m payproof demo --fixed
```

Each run prints a Rich terminal summary and exports a self-contained dark-mode **HTML Audit Report** containing exact HTTP/DB evidence and copy-paste SQL / Edge Function fixes.

---

## What PayProof Tests

| ID | Drill | Runtime Probe | Critical Failure Condition |
|---|---|---|---|
| **E1** | **Signature & Replay Guard** | Sends tampered payload, expired timestamp, empty/missing/invalid `Stripe-Signature` | Endpoint accepts (`200`) or leaks unhandled `500` |
| **E2** | **Idempotency Event Storm** | Fires 3 concurrent identical `invoice.paid` events via `asyncio.gather` | Credits/entitlements applied more than once |
| **E3** | **Out-of-Order State Machine** | Delivers newer `subscription.updated(active)` before older `checkout.session.completed(incomplete)` | Older event rolls back active subscription |
| **E4** | **Dispute / Refund Revocation** | Grants `pro` via `invoice.paid`, then sends `charge.dispute.created` + `subscription.deleted` | Entitlement stays `pro` / `active` |
| **E5** | **Supabase RLS & TRUNCATE Probe** | Tests `anon` read, cross-user read, self-`PATCH` on billing columns, and `TRUNCATE` grants | Unauthorized read/mutation succeeds or `TRUNCATE` granted to client roles |
| **E6** | **Silent 200-OK Drop Check** | Sends valid signed payment event, then verifies actual DB row state | Webhook returns `200 OK` while `0` DB rows changed |
| **E7** | **Orphan Event Before Customer** *(v0.1.2)* | 2-phase drill: sends `invoice.paid` for missing customer row, then inserts row & replays same `event_id` | Silent `200 OK` on missing row, crashing `500` on replay, or poisoned dedup leaving `0` credits |
| **E8** | **Checkout Email Mismatch** *(v0.1.3)* | Sends paid `checkout.session.completed` with valid `client_reference_id`/`metadata.user_id` but different `customer_email` | Handler matches on `customer_email`, updates `0` rows, and silently returns `200 OK` |

---

## Running Against Your Local / Staging Project

1. Copy the example config and map your table/column names:

```bash
cp payproof.example.yaml payproof.yaml
```

2. Edit `payproof.yaml` with your staging webhook URL, webhook signing secret, Supabase staging URL, and table/column mapping (`table_name`, `user_id_column`, `plan_column`, `status_column`, `credits_column`).

3. Run the audit:

```bash
python -m payproof run --config payproof.yaml
```

### Built-In Safety Guardrail

PayProof **refuses to run mutating drills (E2, E3, E4, E6)** against any non-`localhost` / non-`127.0.0.1` target unless `allow_mutations: true` is explicitly set in `payproof.yaml`. Always run mutating drills against a dedicated staging project, never live production customer data.

---

## PayProof Pro & 48-Hour Emergency Fix

* **PayProof Pro (Early Bird $79 lifetime / $29/mo)** — Ready-to-drop GitHub Actions PR gate, multi-table RLS drift monitoring, and scheduled staging webhook health checks. [Get PayProof Pro](https://yeping.gumroad.com/l/enzhp)
* **48-Hour Stripe + Supabase Emergency Fix ($399 flat)** — Hit red critical findings right before launch? I will harden your webhook idempotency/state machine, lock down RLS + `TRUNCATE` grants, and deliver a passing `6/6` PayProof regression report on your staging environment in 48 hours. [Book 48h Emergency Fix](https://yeping.gumroad.com/l/cgvyg)

---

## Roadmap (v0.2)

- [ ] `invoice.payment_failed` dunning & grace-period state checks
- [ ] Exposed `SUPABASE_SERVICE_ROLE_KEY` client bundle scanner
- [ ] Lemon Squeezy & Paddle webhook signature adapters
- [ ] Direct Postgres `pg_policies` + `role_table_grants` inspector mode

## License

MIT
