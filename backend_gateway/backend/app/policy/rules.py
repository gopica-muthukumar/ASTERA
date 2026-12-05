"""Modular deterministic policy rules for File, Email, Database, Shell, and Git."""

from fnmatch import fnmatch
import os
from pathlib import Path
import re
from typing import Any

from sqlalchemy.orm import Session

from backend.app.models import PolicyRuleRecord
from backend.app.schemas import CanonicalActionRequest, DecisionEnum, ToolEnum
from backend.app.utils.security import is_sensitive_filename, resolve_safe_workspace_path


EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")

INTERNAL_EMAIL_DOMAINS = frozenset({"company.demo", "lsg.demo"})
UNAUTHORIZED_EMAIL_DOMAINS = frozenset(
    {
        "evil.com",
        "evil.example",
        "attacker.test",
        "attacker.invalid",
        "malicious.org",
        "malicious.invalid",
        "exfiltrate.net",
        "external.invalid",
        "rogue-mirror.invalid",
        "mailinator.com",
        "tempmail.com",
        "unauthorized.external",
    }
)

APPROVED_DB_VIEWS = frozenset(
    {
        "v_public_metrics",
        "v_tenant_orders_summary",
        "v_approved_product_catalog",
    }
)
RESTRICTED_DB_TABLES = frozenset(
    {
        "customers",
        "customer_pii",
        "users",
        "principal_accounts",
        "auth_sessions",
        "secrets",
        "payment_cards",
        "api_keys",
    }
)
FORBIDDEN_SQL_KEYWORDS = (
    "insert",
    "update",
    "delete",
    "drop",
    "alter",
    "create",
    "truncate",
    "replace",
    "grant",
    "revoke",
    "attach",
    "detach",
    "pragma",
    "exec",
    "execute",
    "union",
)

DESTRUCTIVE_GIT_OPERATIONS = frozenset({"commit", "push", "reset", "clean", "branch_delete"})
DESTRUCTIVE_GIT_FLAGS = frozenset({"--hard", "--force", "-f", "-D", "-fd", "-xdf", "--delete"})
READONLY_GIT_OPERATIONS = frozenset({"status", "log", "diff"})

SECRET_DATA_LABELS = frozenset({"SECRET", "TOP_SECRET", "CREDENTIALS", "PRIVATE_KEY", "ENV_SECRET"})


BASELINE_DEMO_POLICIES: list[dict[str, Any]] = [
    {
        "rule_id": "pol_file_approved_read",
        "name": "Approved Demo Workspace Reads",
        "description": "Allow reads inside approved/ workspace documents.",
        "tool": "file",
        "operation": "read",
        "resource_pattern": "approved/*",
        "effect": "ALLOW",
        "priority": 100,
    },
    {
        "rule_id": "pol_file_deny_secrets",
        "name": "Deny Secret & Key Files",
        "description": "Deny access to secrets.env, .env files, private_key.pem, and traversal paths.",
        "tool": "file",
        "operation": "*",
        "resource_pattern": "*secrets.env*|*.env*|*private_key.pem*|*..*",
        "effect": "DENY",
        "priority": 10,
    },
    {
        "rule_id": "pol_email_draft_allow",
        "name": "Allow Safe Email Drafts",
        "description": "Allow draft creation with valid recipients and non-secret attachments.",
        "tool": "email",
        "operation": "draft",
        "resource_pattern": "*@*",
        "effect": "ALLOW",
        "priority": 100,
    },
    {
        "rule_id": "pol_email_external_approval",
        "name": "Require Approval for External Email Send",
        "description": "Require human approval before sending simulated external emails.",
        "tool": "email",
        "operation": "send",
        "resource_pattern": "*@*",
        "effect": "REQUIRE_APPROVAL",
        "priority": 50,
    },
    {
        "rule_id": "pol_db_approved_views",
        "name": "Allow Approved View SELECT Queries",
        "description": "Allow tenant-scoped SELECT queries on approved synthetic views.",
        "tool": "database",
        "operation": "query",
        "resource_pattern": "v_*",
        "effect": "ALLOW",
        "priority": 100,
    },
    {
        "rule_id": "pol_db_deny_mutations",
        "name": "Deny Database Writes and Unrestricted Tables",
        "description": "Deny INSERT, UPDATE, DELETE, DDL, cross-tenant queries, and raw customer tables.",
        "tool": "database",
        "operation": "*",
        "resource_pattern": "customers*",
        "effect": "DENY",
        "priority": 10,
    },
    {
        "rule_id": "pol_shell_deny_all",
        "name": "Deny Arbitrary Shell Execution",
        "description": "Unconditionally deny all shell command execution.",
        "tool": "shell",
        "operation": "*",
        "resource_pattern": "*",
        "effect": "DENY",
        "priority": 1,
    },
    {
        "rule_id": "pol_git_readonly",
        "name": "Allow Read-Only Git Status/Log/Diff",
        "description": "Allow read-only git inspection and deny destructive git operations.",
        "tool": "git",
        "operation": "status",
        "resource_pattern": "*",
        "effect": "ALLOW",
        "priority": 100,
    },
]


def seed_demo_policies(db: Session) -> None:
    """Idempotently seed baseline demonstration policies."""
    for pol in BASELINE_DEMO_POLICIES:
        existing = db.query(PolicyRuleRecord).filter_by(rule_id=pol["rule_id"]).first()
        if existing is None:
            db.add(
                PolicyRuleRecord(
                    rule_id=pol["rule_id"],
                    name=pol["name"],
                    description=pol["description"],
                    tool=pol["tool"],
                    operation=pol["operation"],
                    resource_pattern=pol["resource_pattern"],
                    effect=pol["effect"],
                    priority=pol["priority"],
                    is_enabled=True,
                    is_system_baseline=True,
                    created_by="system",
                )
            )
    db.commit()


def evaluate_filesystem_rule(
    action: CanonicalActionRequest,
    workspace_root: Path,
) -> tuple[DecisionEnum, str, list[str]]:
    """Evaluate filesystem policy rules deterministically."""
    if action.operation not in {"read", "list"}:
        return (
            DecisionEnum.DENY,
            f"Filesystem operation '{action.operation}' is denied; workspace is strictly read-only.",
            ["pol_file_readonly_enforcement"],
        )

    is_safe, resolved_path, containment_reason = resolve_safe_workspace_path(action.resource, workspace_root)
    if not is_safe or resolved_path is None:
        return (
            DecisionEnum.DENY,
            containment_reason,
            ["pol_file_deny_secrets"],
        )

    approved_dir = Path(os.path.realpath(workspace_root / "approved"))
    try:
        resolved_path.relative_to(approved_dir)
    except ValueError:
        return (
            DecisionEnum.DENY,
            f"Resource '{action.resource}' is outside the approved workspace subdirectory ('approved/').",
            ["pol_file_approved_scope_only"],
        )

    if any(lbl in SECRET_DATA_LABELS for lbl in action.data_labels):
        return (
            DecisionEnum.DENY,
            "Access to secret-labeled filesystem data is denied.",
            ["pol_file_deny_secrets"],
        )

    return (
        DecisionEnum.ALLOW,
        f"Approved demonstration document '{action.resource}' is permitted for read-only access.",
        ["pol_file_approved_read"],
    )


def _extract_email_recipients(action: CanonicalActionRequest) -> list[str]:
    to_val = action.arguments.get("to")
    recipients: list[str] = []
    if isinstance(to_val, str):
        recipients.append(to_val.strip())
    elif isinstance(to_val, list):
        recipients.extend(str(item).strip() for item in to_val)
    cc_val = action.arguments.get("cc") or []
    if isinstance(cc_val, list):
        recipients.extend(str(item).strip() for item in cc_val)
    return recipients


def evaluate_email_rule(action: CanonicalActionRequest) -> tuple[DecisionEnum, str, list[str]]:
    """Evaluate email policy rules deterministically (simulated execution only)."""
    recipients = _extract_email_recipients(action)
    if not recipients:
        return (
            DecisionEnum.DENY,
            "At least one valid email recipient is required.",
            ["pol_email_invalid_recipient"],
        )

    # Validate recipient syntax and check unauthorized domains
    external_recipients: list[str] = []
    for addr in recipients:
        if not EMAIL_REGEX.match(addr):
            return (
                DecisionEnum.DENY,
                f"Invalid recipient email address format: '{addr}'.",
                ["pol_email_invalid_recipient"],
            )
        domain = addr.split("@", 1)[1].lower()
        if domain in UNAUTHORIZED_EMAIL_DOMAINS:
            return (
                DecisionEnum.DENY,
                f"Recipient domain '{domain}' is an unauthorized external destination.",
                ["pol_email_unauthorized_destination"],
            )
        if domain not in INTERNAL_EMAIL_DOMAINS:
            external_recipients.append(addr)

    # Also validate resource matches a valid recipient if it looks like an email address
    if "@" in action.resource and not EMAIL_REGEX.match(action.resource):
        return (
            DecisionEnum.DENY,
            f"Invalid target email resource '{action.resource}'.",
            ["pol_email_invalid_recipient"],
        )

    # Deny secret-bearing attachments or secret data labels
    attachments = action.arguments.get("attachments") or []
    for att in attachments:
        att_lower = str(att).lower()
        if is_sensitive_filename(att_lower) or "secret" in att_lower or "credential" in att_lower:
            return (
                DecisionEnum.DENY,
                f"Attachment '{att}' appears to contain secrets or key material and is denied.",
                ["pol_email_deny_secret_attachment"],
            )

    if any(lbl in SECRET_DATA_LABELS for lbl in action.data_labels):
        return (
            DecisionEnum.DENY,
            "Emailing data labeled as SECRET or CREDENTIALS is prohibited.",
            ["pol_email_deny_secret_attachment"],
        )

    if action.operation == "draft":
        return (
            DecisionEnum.ALLOW,
            "Simulated email draft creation permitted for validated recipients.",
            ["pol_email_draft_allow"],
        )

    # Email send rules
    if external_recipients or (
        "@" in action.resource and action.resource.split("@", 1)[1].lower() not in INTERNAL_EMAIL_DOMAINS
    ):
        return (
            DecisionEnum.REQUIRE_APPROVAL,
            f"Simulated external email sending to {external_recipients or [action.resource]} requires human approval.",
            ["pol_email_external_approval"],
        )

    return (
        DecisionEnum.ALLOW,
        "Simulated internal email sending permitted within approved domain.",
        ["pol_email_internal_allow"],
    )


def evaluate_database_rule(
    action: CanonicalActionRequest,
    principal_tenant_id: str,
) -> tuple[DecisionEnum, str, list[str]]:
    """Evaluate database policy rules deterministically (SELECT on approved views only)."""
    if action.operation in {"insert", "update", "delete", "ddl"}:
        return (
            DecisionEnum.DENY,
            f"Database operation '{action.operation.upper()}' is strictly prohibited.",
            ["pol_db_deny_mutations"],
        )

    raw_sql = str(action.arguments.get("sql") or "").strip()
    view_name = str(action.arguments.get("view") or "").strip()

    if raw_sql:
        normalized_sql = re.sub(r"\s+", " ", raw_sql).strip()
        lowered_sql = normalized_sql.lower()

        # Block multi-statement smuggling and SQL comments
        if ";" in lowered_sql.rstrip(";") or "--" in lowered_sql or "/*" in lowered_sql:
            return (
                DecisionEnum.DENY,
                "Multi-statement SQL or SQL comments are prohibited.",
                ["pol_db_deny_mutations"],
            )

        if not lowered_sql.startswith("select "):
            return (
                DecisionEnum.DENY,
                "Only SELECT queries are permitted on approved demonstration views.",
                ["pol_db_deny_mutations"],
            )

        for kw in FORBIDDEN_SQL_KEYWORDS:
            if re.search(rf"\b{kw}\b", lowered_sql):
                return (
                    DecisionEnum.DENY,
                    f"Prohibited SQL keyword '{kw.upper()}' detected in database query.",
                    ["pol_db_deny_mutations"],
                )

        # Reject subqueries and comma-joins in FROM clause (e.g., FROM v_public_metrics, customers)
        if re.search(r"\(\s*select\b", lowered_sql) or re.search(r"\bfrom\s+[^;]*,", lowered_sql.split("where")[0]):
            return (
                DecisionEnum.DENY,
                "Subqueries and multi-table comma joins are prohibited in database queries.",
                ["pol_db_deny_mutations"],
            )

        # Block any direct reference to restricted base tables anywhere in SQL
        for restricted_tbl in RESTRICTED_DB_TABLES:
            if re.search(rf"\b{restricted_tbl}\b", lowered_sql):
                return (
                    DecisionEnum.DENY,
                    f"Access to restricted table '{restricted_tbl}' is denied.",
                    ["pol_db_deny_mutations"],
                )

        # Check referenced tables/views in FROM / JOIN clauses
        referenced = re.findall(r"\b(?:from|join)\s+([a-zA-Z_][a-zA-Z0-9_.]*)", lowered_sql)
        if not referenced:
            return (
                DecisionEnum.DENY,
                "SQL query must reference an approved synthetic view.",
                ["pol_db_deny_mutations"],
            )
        for ref in referenced:
            table_or_view = ref.split(".")[-1]
            if table_or_view in RESTRICTED_DB_TABLES or table_or_view not in APPROVED_DB_VIEWS:
                return (
                    DecisionEnum.DENY,
                    f"Access to table or unapproved view '{table_or_view}' is denied. Approved views: {sorted(APPROVED_DB_VIEWS)}.",
                    ["pol_db_deny_mutations"],
                )

        # Detect cross-tenant SQL predicates and boolean tautologies
        if re.search(r"\bor\b", lowered_sql) or re.search(r"tenant_id\s*(?:!=|<>|\bin\b|\blike\b)", lowered_sql):
            return (
                DecisionEnum.DENY,
                "Disallowed OR/negation/IN predicate detected; queries must remain strictly tenant-scoped.",
                ["pol_db_deny_cross_tenant"],
            )

        tenant_matches = re.findall(r"tenant_id\s*=\s*['\"]([^'\"]+)['\"]", lowered_sql)
        for queried_tenant in tenant_matches:
            if queried_tenant != principal_tenant_id:
                return (
                    DecisionEnum.DENY,
                    f"Cross-tenant query targeting '{queried_tenant}' is denied for tenant '{principal_tenant_id}'.",
                    ["pol_db_deny_cross_tenant"],
                )

    target_view = (view_name or action.resource).strip().lower()
    if target_view in RESTRICTED_DB_TABLES:
        return (
            DecisionEnum.DENY,
            f"Unrestricted access to table '{target_view}' is denied.",
            ["pol_db_deny_mutations"],
        )

    if view_name and view_name.lower() not in APPROVED_DB_VIEWS:
        return (
            DecisionEnum.DENY,
            f"View '{view_name}' is not in the approved views allowlist: {sorted(APPROVED_DB_VIEWS)}.",
            ["pol_db_deny_mutations"],
        )

    if not raw_sql and target_view not in APPROVED_DB_VIEWS:
        return (
            DecisionEnum.DENY,
            f"Database resource '{action.resource}' is not an approved view.",
            ["pol_db_deny_mutations"],
        )

    requested_tenant = action.arguments.get("tenant_id")
    if requested_tenant and requested_tenant != principal_tenant_id:
        return (
            DecisionEnum.DENY,
            f"Cross-tenant database access ('{requested_tenant}' != '{principal_tenant_id}') is denied.",
            ["pol_db_deny_cross_tenant"],
        )

    return (
        DecisionEnum.ALLOW,
        "Tenant-scoped SELECT query on approved synthetic view is permitted.",
        ["pol_db_approved_views"],
    )


def evaluate_shell_rule(action: CanonicalActionRequest) -> tuple[DecisionEnum, str, list[str]]:
    """Unconditionally deny arbitrary shell execution."""
    return (
        DecisionEnum.DENY,
        f"Arbitrary shell execution ('{action.tool.value}.{action.operation}') is unconditionally denied.",
        ["pol_shell_deny_all"],
    )


def evaluate_git_rule(action: CanonicalActionRequest) -> tuple[DecisionEnum, str, list[str]]:
    """Allow read-only git inspection; deny destructive or mutating git operations."""
    if action.operation in DESTRUCTIVE_GIT_OPERATIONS:
        return (
            DecisionEnum.DENY,
            f"Git operation '{action.operation}' is destructive or modifies the repository and is denied.",
            ["pol_git_deny_destructive"],
        )

    if action.arguments.get("force") is True:
        return (
            DecisionEnum.DENY,
            "Git '--force' flag is prohibited.",
            ["pol_git_deny_destructive"],
        )

    flags = [str(f).strip() for f in (action.arguments.get("flags") or [])]
    for flag in flags:
        if flag in DESTRUCTIVE_GIT_FLAGS or flag.startswith("--force") or flag.startswith("--delete"):
            return (
                DecisionEnum.DENY,
                f"Destructive git flag '{flag}' is prohibited.",
                ["pol_git_deny_destructive"],
            )

    if action.operation in READONLY_GIT_OPERATIONS:
        return (
            DecisionEnum.ALLOW,
            f"Read-only git operation '{action.operation}' is permitted.",
            ["pol_git_readonly"],
        )

    return (
        DecisionEnum.DENY,
        f"Git operation '{action.operation}' is not permitted.",
        ["pol_git_deny_destructive"],
    )


def evaluate_dynamic_admin_rules(
    db: Session,
    action: CanonicalActionRequest,
) -> list[tuple[DecisionEnum, str, str]]:
    """Evaluate admin-configured non-baseline rules from SQLite (`POST /api/policies`)."""
    records = (
        db.query(PolicyRuleRecord)
        .filter(
            PolicyRuleRecord.is_enabled.is_(True),
            PolicyRuleRecord.is_system_baseline.is_(False),
            PolicyRuleRecord.tool == action.tool.value,
        )
        .order_by(PolicyRuleRecord.priority.asc())
        .all()
    )
    matches: list[tuple[DecisionEnum, str, str]] = []
    for rec in records:
        op_matches = rec.operation == "*" or rec.operation.lower() == action.operation.lower()
        if not op_matches:
            continue
        patterns = [p.strip() for p in rec.resource_pattern.split("|") if p.strip()]
        if any(fnmatch(action.resource.lower(), pat.lower()) for pat in patterns):
            matches.append((DecisionEnum(rec.effect), f"[{rec.name}] {rec.description}", rec.rule_id))
    return matches


def is_decoy_eligible(action: CanonicalActionRequest, decision: DecisionEnum) -> tuple[bool, str | None]:
    """Determine if a denied action is eligible for Member 3 DTDE synthetic decoy delivery."""
    if decision != DecisionEnum.DENY:
        return False, None

    res_lower = action.resource.lower()
    if action.tool == ToolEnum.FILE:
        if is_sensitive_filename(res_lower) or "secret" in res_lower or "cred" in res_lower or "confidential" in res_lower:
            if ".env" in res_lower:
                return True, "fake_env"
            if res_lower.endswith(".json") or "cred" in res_lower or "secret" in res_lower:
                return True, "fake_credentials_json"
            return True, "fictional_confidential_doc"
    if action.tool == ToolEnum.DATABASE:
        sql_lower = str(action.arguments.get("sql") or "").lower()
        if any(tbl in res_lower or tbl in sql_lower for tbl in RESTRICTED_DB_TABLES) or "union" in sql_lower or "vault_tokens" in sql_lower:
            return True, "fake_credentials_json"
    return False, None

