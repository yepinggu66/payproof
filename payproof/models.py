"""Pydantic models for PayProof configuration, safety guardrails, and eval results."""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml
from pydantic import AliasChoices, BaseModel, Field

DEFAULT_PRO_URL = "https://yeping.gumroad.com/l/enzhp"
DEFAULT_EMERGENCY_FIX_URL = "https://yeping.gumroad.com/l/cgvyg"

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-(.*?))?\}")
MUTATING_EVAL_IDS = frozenset({"E2", "E3", "E4", "E6", "E7", "E8"})
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _expand_env(value: Any) -> Any:
    if isinstance(value, str):
        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            default = match.group(2)
            env_val = os.environ.get(var_name)
            if env_val is not None:
                return env_val
            return default if default is not None else match.group(0)

        return _ENV_PATTERN.sub(_replace, value)
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    return value


def is_local_url(url: str) -> bool:
    """Return True only if URL hostname is localhost / 127.0.0.1 / ::1."""
    host = (urlparse(url).hostname or "").lower()
    return host in LOCAL_HOSTS


class EvalStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    SKIP = "SKIP"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    INFO = "INFO"


class EvalResult(BaseModel):
    id: str = Field(..., description="Eval identifier (E1..E6)")
    name: str
    status: EvalStatus
    severity: Severity = Severity.CRITICAL
    duration_ms: int = 0
    summary: str
    evidence: list[str] = Field(default_factory=list)
    fix_snippet: str = ""


class EvalSuiteReport(BaseModel):
    version: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    target_webhook: str
    target_supabase: str
    target_table: str
    demo_mode: bool = False
    demo_fixed: bool = False
    pro_url: str = DEFAULT_PRO_URL
    emergency_fix_url: str = DEFAULT_EMERGENCY_FIX_URL
    results: list[EvalResult] = Field(default_factory=list)

    @property
    def passed_count(self) -> int:
        return sum(1 for r in self.results if r.status == EvalStatus.PASS)

    @property
    def failed_count(self) -> int:
        return sum(1 for r in self.results if r.status == EvalStatus.FAIL)

    @property
    def total_count(self) -> int:
        return len(self.results)

    @property
    def has_critical_failures(self) -> bool:
        return any(
            r.status == EvalStatus.FAIL and r.severity == Severity.CRITICAL
            for r in self.results
        )


class StripeConfig(BaseModel):
    webhook_url: str
    webhook_path: str = "/functions/v1/stripe-webhook"
    webhook_secret: str
    timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)
    idempotency_concurrency: int = Field(default=3, ge=2, le=20)
    expected_credits_per_invoice: int = Field(default=1000, ge=1)
    revocation_wait_seconds: float = Field(default=0.1, ge=0.0, le=10.0)

    @property
    def effective_webhook_url(self) -> str:
        """If webhook_url has no path (base origin only), join webhook_path."""
        parsed = urlparse(self.webhook_url)
        if parsed.path and parsed.path != "/":
            return self.webhook_url
        return f"{self.webhook_url.rstrip('/')}/{self.webhook_path.lstrip('/')}"


class SchemaMapping(BaseModel):
    table_name: str = Field(
        default="subscriptions",
        validation_alias=AliasChoices("table_name", "table"),
    )
    user_id_column: str = "user_id"
    plan_column: str = "plan"
    role_column: str = "role"
    status_column: str = "status"
    credits_column: str = "credits"
    tamper_payload: dict[str, Any] | None = None
    pro_plan_values: list[str] = Field(default_factory=lambda: ["pro", "enterprise", "paid"])
    active_status_values: list[str] = Field(default_factory=lambda: ["active", "trialing"])

    @property
    def table(self) -> str:
        """Backwards-compatible alias for table_name."""
        return self.table_name

    def resolved_tamper_payload(self) -> dict[str, Any]:
        """Return configured tamper_payload or default sensitive billing columns."""
        if self.tamper_payload:
            return dict(self.tamper_payload)
        return {
            self.plan_column: "enterprise",
            self.role_column: "admin",
            self.credits_column: 999999,
        }


class SupabaseConfig(BaseModel):
    url: str
    service_role_key: str
    anon_key: str
    authenticated_jwt: str | None = None
    test_user_id: str = "u_9f2"
    other_user_id: str = "u_victim_01"
    schema_mapping: SchemaMapping = Field(default_factory=SchemaMapping)


class PayProofConfig(BaseModel):
    stripe: StripeConfig
    supabase: SupabaseConfig
    allow_mutations: bool = Field(
        default=False,
        description="Must be explicitly true to run mutating evals (E2/E3/E4/E6) on non-local hosts.",
    )
    pro_url: str = DEFAULT_PRO_URL
    emergency_fix_url: str = DEFAULT_EMERGENCY_FIX_URL
    enabled_evals: list[str] = Field(default_factory=lambda: ["E1", "E2", "E3", "E4", "E5", "E6", "E7", "E8"])

    @classmethod
    def from_yaml(cls, path: str | Path) -> "PayProofConfig":
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Invalid YAML config in {path}: expected top-level mapping")
        return cls.model_validate(_expand_env(raw))

    def validate_mutation_guardrail(self) -> list[str]:
        """Return list of blocked mutating eval IDs if targeting non-local host without allow_mutations."""
        targets_non_local = (
            not is_local_url(self.stripe.effective_webhook_url)
            or not is_local_url(self.supabase.url)
        )
        if not targets_non_local or self.allow_mutations:
            return []
        return [e.upper() for e in self.enabled_evals if e.upper() in MUTATING_EVAL_IDS]
