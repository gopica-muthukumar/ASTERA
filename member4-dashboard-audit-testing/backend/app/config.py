"""Application configuration for the Member 04 Audit & Dashboard service."""

from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables (safe defaults for local dev)."""

    model_config = SettingsConfigDict(
        env_prefix="LSG_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: str = "development"
    mock_mode: bool = True
    database_url: str = f"sqlite:///{(Path(__file__).resolve().parents[1] / 'data' / 'lsg_audit.db').as_posix()}"
    allowed_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    approval_ttl_seconds: int = 300
    policy_version: str = "v1.4.0-mock"
    default_principal: str = "operator.secops@demo.local"

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
