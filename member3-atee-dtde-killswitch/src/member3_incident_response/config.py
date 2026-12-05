"""Runtime configuration for Member 03 (ATEE, DTDE, Kill Switch & Recovery)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None:
        return default
    value = float(raw)
    if value <= 0:
        raise ValueError(f"{name} must be positive, got {value}")
    return value


def _env_tuple(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.getenv(name)
    if raw is None:
        return default
    items = tuple(part.strip() for part in raw.split(",") if part.strip())
    return items or default


@dataclass(frozen=True)
class Settings:
    """Immutable configuration with safe production defaults and test overrides."""

    env: str = "development"
    log_level: str = "INFO"
    database_url: str = "sqlite:///./lsg_member3.db"

    # ATEE default timings: 10s check interval, 5m intensive window, 20m extended window.
    atee_check_interval_seconds: float = 10.0
    atee_intensive_window_seconds: float = 300.0
    atee_extended_window_seconds: float = 1200.0
    atee_start_background_worker: bool = True

    # DTDE settings: synthetic decoy delivery only after gateway denial + policy approval.
    dtde_enabled: bool = True
    dtde_default_policy_allow_decoy: bool = False

    # Kill-switch recovery controls (least-privilege defaults).
    recovery_authorized_reviewers: tuple[str, ...] = field(
        default_factory=lambda: ("demo_reviewer", "demo_admin", "sec-reviewer-01", "admin-reviewer-01")
    )
    recovery_default_allowed_tools: tuple[str, ...] = field(
        default_factory=lambda: ("file.read",)
    )
    recovery_default_max_scope: str = "read:public"

    def __post_init__(self) -> None:
        if self.atee_check_interval_seconds <= 0:
            raise ValueError("atee_check_interval_seconds must be > 0")
        if self.atee_intensive_window_seconds <= 0:
            raise ValueError("atee_intensive_window_seconds must be > 0")
        if self.atee_extended_window_seconds < self.atee_intensive_window_seconds:
            raise ValueError(
                "atee_extended_window_seconds must be >= atee_intensive_window_seconds"
            )

    @property
    def sqlite_path(self) -> str:
        """Extract local SQLite file path (or ':memory:') from database_url."""
        prefix = "sqlite:///"
        if not self.database_url.startswith(prefix):
            raise ValueError(
                "MVP storage supports sqlite:/// URLs; repository interface is PostgreSQL-ready."
            )
        return self.database_url[len(prefix) :]

    @classmethod
    def from_env(cls) -> Settings:
        """Build settings from environment variables with deterministic defaults."""
        return cls(
            env=os.getenv("LSG_ENV", "development"),
            log_level=os.getenv("LSG_LOG_LEVEL", "INFO"),
            database_url=os.getenv("LSG_DATABASE_URL", "sqlite:///./lsg_member3.db"),
            atee_check_interval_seconds=_env_float(
                "LSG_ATEE_CHECK_INTERVAL_SECONDS", 10.0
            ),
            atee_intensive_window_seconds=_env_float(
                "LSG_ATEE_INTENSIVE_WINDOW_SECONDS", 300.0
            ),
            atee_extended_window_seconds=_env_float(
                "LSG_ATEE_EXTENDED_WINDOW_SECONDS", 1200.0
            ),
            atee_start_background_worker=_env_bool(
                "LSG_ATEE_START_BACKGROUND_WORKER", True
            ),
            dtde_enabled=_env_bool("LSG_DTDE_ENABLED", True),
            dtde_default_policy_allow_decoy=_env_bool(
                "LSG_DTDE_DEFAULT_POLICY_ALLOW_DECOY", False
            ),
            recovery_authorized_reviewers=_env_tuple(
                "LSG_RECOVERY_AUTHORIZED_REVIEWERS",
                ("demo_reviewer", "demo_admin", "sec-reviewer-01", "admin-reviewer-01"),
            ),
            recovery_default_allowed_tools=_env_tuple(
                "LSG_RECOVERY_DEFAULT_ALLOWED_TOOLS", ("file.read",)
            ),
            recovery_default_max_scope=os.getenv(
                "LSG_RECOVERY_DEFAULT_MAX_SCOPE", "read:public"
            ),
        )
