"""Demonstration authentication, session validation, and RBAC permission mapping."""

from dataclasses import dataclass
from datetime import timedelta
import uuid

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database import get_db, utc_now
from backend.app.models import AuthSession, PrincipalAccount
from backend.app.schemas import RoleEnum, ToolEnum
from backend.app.utils.security import generate_token, hash_password, hash_token, verify_password


bearer_scheme = HTTPBearer(auto_error=False)


# Synthetic demonstration accounts ONLY (no real credentials).
# Passwords are stored exclusively as salted PBKDF2-HMAC-SHA256 hashes in SQLite.
DEMO_ACCOUNTS: list[dict[str, str]] = [
    {
        "principal": "demo_admin",
        "display_name": "Security Gateway Admin",
        "role": RoleEnum.ADMIN.value,
        "tenant_id": "tenant_alpha",
        "demo_password": "AdminDemo!Pass2026",
    },
    {
        "principal": "demo_reviewer",
        "display_name": "Human Security Reviewer",
        "role": RoleEnum.REVIEWER.value,
        "tenant_id": "tenant_alpha",
        "demo_password": "ReviewerDemo!Pass2026",
    },
    {
        "principal": "demo_user",
        "display_name": "Standard Analyst User",
        "role": RoleEnum.USER.value,
        "tenant_id": "tenant_alpha",
        "demo_password": "UserDemo!Pass2026",
    },
    {
        "principal": "demo_agent",
        "display_name": "Autonomous Assistant Agent",
        "role": RoleEnum.AGENT.value,
        "tenant_id": "tenant_alpha",
        "demo_password": "AgentDemo!Pass2026",
    },
    {
        "principal": "tenant_beta_user",
        "display_name": "Tenant Beta User",
        "role": RoleEnum.USER.value,
        "tenant_id": "tenant_beta",
        "demo_password": "BetaDemo!Pass2026",
    },
]


# Role-Based Access Control (RBAC) mapping: Role -> allowed tools & operations
ROLE_TOOL_PERMISSIONS: dict[RoleEnum, dict[ToolEnum, frozenset[str]]] = {
    RoleEnum.ADMIN: {
        ToolEnum.FILE: frozenset({"read", "list"}),
        ToolEnum.EMAIL: frozenset({"draft", "send"}),
        ToolEnum.DATABASE: frozenset({"query", "select"}),
        ToolEnum.GIT: frozenset({"status", "log", "diff"}),
        # Even ADMIN is subject to deterministic policy (e.g., shell remains denied by policy)
        ToolEnum.SHELL: frozenset({"exec", "run"}),
    },
    RoleEnum.REVIEWER: {
        ToolEnum.FILE: frozenset({"read", "list"}),
        ToolEnum.EMAIL: frozenset({"draft"}),
        ToolEnum.DATABASE: frozenset({"query", "select"}),
        ToolEnum.GIT: frozenset({"status", "log", "diff"}),
    },
    RoleEnum.USER: {
        ToolEnum.FILE: frozenset({"read", "list"}),
        ToolEnum.EMAIL: frozenset({"draft", "send"}),
        ToolEnum.DATABASE: frozenset({"query", "select"}),
        ToolEnum.GIT: frozenset({"status", "log", "diff"}),
    },
    RoleEnum.AGENT: {
        ToolEnum.FILE: frozenset({"read"}),
        ToolEnum.EMAIL: frozenset({"draft", "send"}),
        ToolEnum.DATABASE: frozenset({"query", "select"}),
        ToolEnum.GIT: frozenset({"status", "log", "diff"}),
    },
}


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Trusted server-side identity resolved strictly from the authenticated session."""

    principal: str
    display_name: str
    role: RoleEnum
    tenant_id: str
    session_id: str


def seed_demo_accounts(db: Session) -> None:
    """Idempotently seed synthetic demonstration accounts with salted password hashes."""
    for account_data in DEMO_ACCOUNTS:
        existing = db.query(PrincipalAccount).filter_by(principal=account_data["principal"]).first()
        if existing is None:
            record = PrincipalAccount(
                principal=account_data["principal"],
                display_name=account_data["display_name"],
                role=account_data["role"],
                tenant_id=account_data["tenant_id"],
                password_hash=hash_password(account_data["demo_password"]),
                is_active=True,
            )
            db.add(record)
    db.commit()


def authenticate_user(db: Session, principal: str, password: str) -> tuple[str, AuthSession, PrincipalAccount]:
    """Authenticate credentials and issue a server-side session (raw token is never stored)."""
    account = db.query(PrincipalAccount).filter_by(principal=principal).first()
    if account is None or not account.is_active or not verify_password(password, account.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid principal or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    settings = get_settings()
    raw_token = generate_token("lsg")
    session = AuthSession(
        session_id=f"sess_{uuid.uuid4().hex[:16]}",
        principal=account.principal,
        token_hash=hash_token(raw_token),
        is_revoked=False,
        created_at=utc_now(),
        expires_at=utc_now() + timedelta(minutes=settings.session_ttl_minutes),
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return raw_token, session, account


def resolve_principal_from_token(db: Session, raw_token: str) -> AuthenticatedPrincipal:
    """Validate bearer token against server-side session store and return trusted identity."""
    token_digest = hash_token(raw_token)
    session = db.query(AuthSession).filter_by(token_hash=token_digest).first()
    if session is None or session.is_revoked:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked authentication session.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if session.expires_at <= utc_now():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication session has expired.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    account = session.account
    if account is None or not account.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated account is inactive or missing.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return AuthenticatedPrincipal(
        principal=account.principal,
        display_name=account.display_name,
        role=RoleEnum(account.role),
        tenant_id=account.tenant_id,
        session_id=session.session_id,
    )


def revoke_session(db: Session, raw_token: str) -> bool:
    """Revoke an active Bearer session token on logout."""
    token_digest = hash_token(raw_token)
    session = db.query(AuthSession).filter_by(token_hash=token_digest).first()
    if session is None:
        return False
    session.is_revoked = True
    db.commit()
    return True


def get_current_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> AuthenticatedPrincipal:
    """FastAPI dependency that enforces Bearer token authentication."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Provide a valid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return resolve_principal_from_token(db, credentials.credentials)


def require_roles(*allowed_roles: RoleEnum):
    """FastAPI dependency factory enforcing endpoint-level RBAC."""

    def _dependency(
        identity: AuthenticatedPrincipal = Depends(get_current_principal),
    ) -> AuthenticatedPrincipal:
        if identity.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{identity.role.value}' is not authorized for this endpoint.",
            )
        return identity

    return _dependency


def check_role_tool_permission(role: RoleEnum, tool: ToolEnum, operation: str) -> tuple[bool, str]:
    """Check whether the trusted RBAC role is allowed to propose/use the tool and operation."""
    allowed_for_role = ROLE_TOOL_PERMISSIONS.get(role, {})
    if tool not in allowed_for_role:
        return False, f"Role '{role.value}' does not have permission for tool '{tool.value}'."
    allowed_ops = allowed_for_role[tool]
    if operation not in allowed_ops:
        return (
            False,
            f"Role '{role.value}' is not permitted to perform '{tool.value}.{operation}'.",
        )
    return True, f"Role '{role.value}' is permitted to request '{tool.value}.{operation}'."

