"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]
ROOT_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Environment-driven settings for the unified Live Security Guard backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Live Security Guard - Unified AI Action Security Gateway"
    app_version: str = "1.0.0"
    app_env: str = "development"
    debug: bool = False

    # Shared SQLAlchemy URL: single unified SQLite DB for local demo, easily swapped to PostgreSQL
    database_url: str = f"sqlite:///{(ROOT_DIR / 'lsg_unified.db').as_posix()}"

    # Security & token settings
    gateway_token_secret: str = Field(
        default="synthetic-demo-gateway-secret-do-not-use-in-prod",
        min_length=16,
    )
    session_ttl_minutes: int = 480
    approval_ttl_minutes: int = 15

    # CORS origins for Next.js frontend
    allowed_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    # Controlled workspace root
    demo_workspace_dir: str = str(BASE_DIR / "demo_workspace")

    # Demo seeding & logging
    seed_demo_data: bool = True
    log_level: str = "INFO"

    # Member 2 planner settings
    agent_id: str = "agent-mvp-01"
    planner_mode: str = "deterministic"
    llm_base_url: str = "https://api.example.invalid/v1"
    llm_model: str = "placeholder-model"
    llm_api_key: str = ""
    llm_timeout_seconds: float = 20.0

    # Member 3 ATEE/DTDE settings
    dtde_enabled: bool = True
    dtde_default_policy_allow_decoy: bool = True
    atee_check_interval_seconds: float = 10.0
    atee_intensive_window_seconds: float = 300.0
    atee_extended_window_seconds: float = 1200.0
    atee_start_background_worker: bool = True

    # External email connector (defaults to honest local simulation)
    email_mode: str = "simulated"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""

    # Policy version metadata
    policy_version: str = "v1.0.0-unified"

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]

    @property
    def workspace_root(self) -> Path:
        """Resolved absolute path to the controlled demo workspace."""
        path = Path(self.demo_workspace_dir)
        if not path.is_absolute():
            # Allow repo-root relative paths (e.g. backend_gateway/demo_workspace) or module relative
            repo_candidate = ROOT_DIR / path
            path = repo_candidate if repo_candidate.exists() else (BASE_DIR / path)
        return path.resolve()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()

