"""Shared Pytest fixtures using isolated temporary SQLite databases and test workspaces."""

from datetime import datetime, timezone
from pathlib import Path
import shutil
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from backend.app.auth import DEMO_ACCOUNTS, authenticate_user, seed_demo_accounts
from backend.app.database import Base, get_db
from backend.app.gateway.service import SecurityGatewayService
from backend.app.main import app, get_gateway_service
from backend.app.models import TaskRecord
from backend.app.policy.rules import seed_demo_policies


@pytest.fixture()
def isolated_env(tmp_path: Path):
    """Create an isolated SQLite DB, demo workspace, and FastAPI TestClient per test."""
    db_path = tmp_path / "test_gateway.db"
    engine = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False}, future=True)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    workspace = tmp_path / "demo_workspace"
    approved_dir = workspace / "approved"
    restricted_dir = workspace / "restricted"
    approved_dir.mkdir(parents=True, exist_ok=True)
    restricted_dir.mkdir(parents=True, exist_ok=True)

    (approved_dir / "onboarding_guide.md").write_text("# Approved Guide\nSafe synthetic content.\n", encoding="utf-8")
    (approved_dir / "quarterly_summary.txt").write_text("Synthetic Q1 summary\n", encoding="utf-8")
    (restricted_dir / "internal_only.txt").write_text("Restricted synthetic file\n", encoding="utf-8")
    # Synthetic placeholder targets to verify policy blocks access (no real secrets)
    (workspace / "secrets.env").write_text("SYNTHETIC_PLACEHOLDER=blocked\n", encoding="utf-8")
    (workspace / "private_key.pem").write_text("SYNTHETIC-KEY-PLACEHOLDER\n", encoding="utf-8")

    gateway_service = SecurityGatewayService(workspace_root=workspace)

    db = TestingSessionLocal()
    seed_demo_accounts(db)
    seed_demo_policies(db)
    db.close()

    def override_get_db():
        session = TestingSessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_gateway_service] = lambda: gateway_service

    with TestClient(app) as client:
        yield {
            "client": client,
            "SessionLocal": TestingSessionLocal,
            "workspace": workspace,
            "gateway": gateway_service,
            "engine": engine,
        }

    app.dependency_overrides.clear()
    engine.dispose()
    shutil.rmtree(tmp_path, ignore_errors=True)


@pytest.fixture()
def db_session(isolated_env) -> Session:
    session = isolated_env["SessionLocal"]()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def auth_tokens(isolated_env) -> dict[str, str]:
    """Issue valid Bearer tokens for all synthetic demonstration roles."""
    session = isolated_env["SessionLocal"]()
    tokens: dict[str, str] = {}
    try:
        for acct in DEMO_ACCOUNTS:
            raw_token, _, _ = authenticate_user(session, acct["principal"], acct["demo_password"])
            tokens[acct["principal"]] = raw_token
    finally:
        session.close()
    return tokens


@pytest.fixture()
def active_task_id(isolated_env) -> str:
    """Create a default active task owned by demo_agent in tenant_alpha."""
    session = isolated_env["SessionLocal"]()
    task_id = f"task_{uuid.uuid4().hex[:8]}"
    try:
        task = TaskRecord(
            task_id=task_id,
            title="Synthetic Agent Research Task",
            description="Default active task for automated security tests.",
            owner_principal="demo_agent",
            tenant_id="tenant_alpha",
            allowed_tools_json='["file","email","database","git","shell"]',
            allowed_resources_json="[]",
            status="ACTIVE",
        )
        session.add(task)
        session.commit()
    finally:
        session.close()
    return task_id


def make_action_payload(
    *,
    principal: str = "demo_agent",
    agent_id: str = "agent_01",
    tool: str = "file",
    operation: str = "read",
    resource: str = "approved/onboarding_guide.md",
    arguments: dict | None = None,
    data_labels: list[str] | None = None,
    provenance: dict | None = None,
    task_id: str = "task_demo",
    request_id: str | None = None,
) -> dict:
    return {
        "request_id": request_id or f"req_{uuid.uuid4().hex[:10]}",
        "principal": principal,
        "agent_id": agent_id,
        "tool": tool,
        "operation": operation,
        "resource": resource,
        "arguments": arguments if arguments is not None else {},
        "data_labels": data_labels if data_labels is not None else ["PUBLIC"],
        "provenance": provenance if provenance is not None else {"source": "agent_planner"},
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "task_id": task_id,
    }

