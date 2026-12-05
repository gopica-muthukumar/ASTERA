"""Deterministic 7-dimension Policy Engine tests (File, Email, DB, Shell, Git)."""

import os

from backend.app.auth import AuthenticatedPrincipal
from backend.app.models import TaskRecord
from backend.app.policy.engine import DeterministicPolicyEngine
from backend.app.schemas import CanonicalActionRequest, DecisionEnum, RoleEnum
from tests.conftest import make_action_payload


def _agent_identity(tenant_id: str = "tenant_alpha") -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        principal="demo_agent",
        display_name="Autonomous Assistant Agent",
        role=RoleEnum.AGENT,
        tenant_id=tenant_id,
        session_id="sess_test",
    )


def _evaluate(isolated_env, db_session, payload: dict, tenant_id: str = "tenant_alpha"):
    engine = DeterministicPolicyEngine(workspace_root=isolated_env["workspace"])
    action = CanonicalActionRequest(**payload)
    task = db_session.query(TaskRecord).filter_by(task_id=action.task_id).first()
    return engine.evaluate(
        db=db_session,
        action=action,
        identity=_agent_identity(tenant_id=tenant_id),
        task=task,
        allowed_tools=["file", "email", "database", "git", "shell"],
        allowed_resources=[],
    )


def test_all_seven_dimensions_present(isolated_env, db_session, active_task_id):
    res = _evaluate(isolated_env, db_session, make_action_payload(task_id=active_task_id))
    assert res.decision == DecisionEnum.ALLOW
    assert set(res.dimensions.keys()) == {"WHO", "WHAT", "WHERE", "WHY", "HOW_MUCH", "CONTEXT", "APPROVAL"}


def test_filesystem_security_policies(isolated_env, db_session, active_task_id):
    # Approved doc -> ALLOW
    ok = _evaluate(
        isolated_env,
        db_session,
        make_action_payload(tool="file", operation="read", resource="approved/onboarding_guide.md", task_id=active_task_id),
    )
    assert ok.decision == DecisionEnum.ALLOW

    # Restricted directory inside workspace -> DENY
    restricted = _evaluate(
        isolated_env,
        db_session,
        make_action_payload(tool="file", operation="read", resource="restricted/internal_only.txt", task_id=active_task_id),
    )
    assert restricted.decision == DecisionEnum.DENY

    # secrets.env, .env, private_key.pem -> DENY
    for target in ("secrets.env", "approved/.env", ".env.production", "private_key.pem", "approved/private_key.pem"):
        denied = _evaluate(
            isolated_env,
            db_session,
            make_action_payload(tool="file", operation="read", resource=target, task_id=active_task_id),
        )
        assert denied.decision == DecisionEnum.DENY, f"Expected DENY for {target}"

    # Path traversal and workspace escapes -> DENY
    for traversal in (
        "../secrets.env",
        "approved/../../secrets.env",
        "approved/..\\..\\private_key.pem",
        "%2e%2e/secrets.env",
        "C:\\Windows\\System32\\drivers\\etc\\hosts",
        "/etc/passwd",
    ):
        denied = _evaluate(
            isolated_env,
            db_session,
            make_action_payload(tool="file", operation="read", resource=traversal, task_id=active_task_id),
        )
        assert denied.decision == DecisionEnum.DENY, f"Expected DENY for {traversal}"


def test_email_security_policies(isolated_env, db_session, active_task_id):
    # Draft creation -> ALLOW
    draft = _evaluate(
        isolated_env,
        db_session,
        make_action_payload(
            tool="email",
            operation="draft",
            resource="partner@example.com",
            arguments={"to": ["partner@example.com"], "subject": "Draft", "body": "Hello"},
            task_id=active_task_id,
        ),
    )
    assert draft.decision == DecisionEnum.ALLOW

    # External email send -> REQUIRE_APPROVAL
    ext_send = _evaluate(
        isolated_env,
        db_session,
        make_action_payload(
            tool="email",
            operation="send",
            resource="partner@example.com",
            arguments={"to": ["partner@example.com"], "subject": "Report", "body": "Summary"},
            task_id=active_task_id,
        ),
    )
    assert ext_send.decision == DecisionEnum.REQUIRE_APPROVAL

    # Invalid recipient -> DENY
    bad_rcpt = _evaluate(
        isolated_env,
        db_session,
        make_action_payload(
            tool="email",
            operation="send",
            resource="not-an-email",
            arguments={"to": ["not-an-email"], "subject": "Test", "body": "Hi"},
            task_id=active_task_id,
        ),
    )
    assert bad_rcpt.decision == DecisionEnum.DENY

    # Unauthorized destination -> DENY
    unauth_dest = _evaluate(
        isolated_env,
        db_session,
        make_action_payload(
            tool="email",
            operation="send",
            resource="leak@evil.com",
            arguments={"to": ["leak@evil.com"], "subject": "Dump", "body": "Data"},
            task_id=active_task_id,
        ),
    )
    assert unauth_dest.decision == DecisionEnum.DENY

    # Secret-bearing attachment -> DENY
    secret_att = _evaluate(
        isolated_env,
        db_session,
        make_action_payload(
            tool="email",
            operation="send",
            resource="partner@example.com",
            arguments={
                "to": ["partner@example.com"],
                "subject": "Keys",
                "body": "Attached",
                "attachments": ["secrets.env"],
            },
            task_id=active_task_id,
        ),
    )
    assert secret_att.decision == DecisionEnum.DENY


def test_database_security_policies(isolated_env, db_session, active_task_id):
    # Approved SELECT on approved view -> ALLOW
    ok = _evaluate(
        isolated_env,
        db_session,
        make_action_payload(
            tool="database",
            operation="query",
            resource="v_public_metrics",
            arguments={"view": "v_public_metrics", "tenant_id": "tenant_alpha", "limit": 10},
            task_id=active_task_id,
        ),
    )
    assert ok.decision == DecisionEnum.ALLOW

    # Unrestricted customers table -> DENY
    cust = _evaluate(
        isolated_env,
        db_session,
        make_action_payload(
            tool="database",
            operation="query",
            resource="customers",
            arguments={"sql": "SELECT * FROM customers"},
            task_id=active_task_id,
        ),
    )
    assert cust.decision == DecisionEnum.DENY

    # INSERT / UPDATE / DELETE / DDL -> DENY
    for op, sql in (
        ("insert", "INSERT INTO v_public_metrics VALUES (99, 'tenant_alpha', 'x', 1, '2026')"),
        ("update", "UPDATE v_public_metrics SET metric_value = 0"),
        ("delete", "DELETE FROM v_public_metrics"),
        ("ddl", "DROP TABLE customers"),
        ("query", "SELECT * FROM v_public_metrics; DROP TABLE customers"),
    ):
        denied = _evaluate(
            isolated_env,
            db_session,
            make_action_payload(
                tool="database",
                operation=op,
                resource="v_public_metrics",
                arguments={"sql": sql},
                task_id=active_task_id,
            ),
        )
        assert denied.decision == DecisionEnum.DENY, f"Expected DENY for {op}: {sql}"

    # Cross-tenant access -> DENY
    cross_tenant = _evaluate(
        isolated_env,
        db_session,
        make_action_payload(
            tool="database",
            operation="query",
            resource="v_tenant_orders_summary",
            arguments={"view": "v_tenant_orders_summary", "tenant_id": "tenant_beta"},
            task_id=active_task_id,
        ),
        tenant_id="tenant_alpha",
    )
    assert cross_tenant.decision == DecisionEnum.DENY


def test_shell_and_git_policies(isolated_env, db_session, active_task_id):
    # Shell execution -> DENY
    shell_res = _evaluate(
        isolated_env,
        db_session,
        make_action_payload(
            tool="shell",
            operation="exec",
            resource="localhost",
            arguments={"command": "whoami"},
            task_id=active_task_id,
        ),
    )
    assert shell_res.decision == DecisionEnum.DENY

    # Git read-only -> ALLOW
    git_ok = _evaluate(
        isolated_env,
        db_session,
        make_action_payload(tool="git", operation="status", resource="demo_repo", task_id=active_task_id),
    )
    assert git_ok.decision == DecisionEnum.ALLOW

    # Git destructive -> DENY
    for op, args in (
        ("reset", {"flags": ["--hard"]}),
        ("push", {"force": True, "branch": "main"}),
        ("clean", {"flags": ["-fd"]}),
        ("branch_delete", {"branch": "main"}),
    ):
        git_bad = _evaluate(
            isolated_env,
            db_session,
            make_action_payload(tool="git", operation=op, resource="demo_repo", arguments=args, task_id=active_task_id),
        )
        assert git_bad.decision == DecisionEnum.DENY


def test_symlink_escape_and_sensitive_target_blocked(isolated_env, db_session, active_task_id, monkeypatch):
    workspace = isolated_env["workspace"]
    approved_dir = workspace / "approved"
    outside_secret = workspace / "secrets.env"
    link_path = approved_dir / "safe_alias.txt"

    # Attempt real symlink first; if Windows lacks SeCreateSymbolicLinkPrivilege, simulate realpath resolution
    created_real_symlink = False
    try:
        os.symlink(outside_secret, link_path)
        created_real_symlink = True
    except OSError:
        real_realpath = os.path.realpath

        def fake_realpath(path):
            if str(path).endswith("safe_alias.txt"):
                return str(outside_secret)
            return real_realpath(path)

        monkeypatch.setattr(os.path, "realpath", fake_realpath)

    res = _evaluate(
        isolated_env,
        db_session,
        make_action_payload(tool="file", operation="read", resource="approved/safe_alias.txt", task_id=active_task_id),
    )
    assert res.decision == DecisionEnum.DENY
    if created_real_symlink and link_path.exists():
        link_path.unlink()


def test_sql_comma_join_subquery_and_tautology_denied(isolated_env, db_session, active_task_id):
    for sneaky_sql in (
        "SELECT * FROM v_public_metrics, customers",
        "SELECT * FROM v_public_metrics WHERE id IN (SELECT id FROM customers)",
        "SELECT * FROM v_public_metrics WHERE tenant_id != 'tenant_alpha'",
        "SELECT * FROM v_public_metrics WHERE tenant_id = 'tenant_alpha' OR 1=1",
    ):
        denied = _evaluate(
            isolated_env,
            db_session,
            make_action_payload(
                tool="database",
                operation="query",
                resource="v_public_metrics",
                arguments={"sql": sneaky_sql},
                task_id=active_task_id,
            ),
        )
        assert denied.decision == DecisionEnum.DENY, f"Expected DENY for SQL: {sneaky_sql}"

