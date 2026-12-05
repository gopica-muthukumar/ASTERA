"""Configuration management for Member 02 agent module."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

try:
    from dotenv import dotenv_values
except ImportError:  # pragma: no cover
    def dotenv_values(_path: Path) -> dict[str, str | None]:
        return {}

from pydantic import BaseModel, Field


class Settings(BaseModel):
    """Runtime settings loaded from environment variables or .env (placeholders in .env.example)."""

    app_name: str = "live-security-guard-member-02"
    agent_id: str = "agent-mvp-01"
    default_principal: str = "demo_agent"
    log_level: str = "INFO"

    use_local_gateway_stub: bool = False
    gateway_base_url: str = "http://127.0.0.1:8000"
    gateway_timeout_seconds: float = 10.0
    gateway_bearer_token: str = ""

    dtde_enabled: bool = True
    dtde_base_url: str = "http://127.0.0.1:8000"

    database_url: str = "sqlite:///./lsg_unified.db"

    planner_mode: str = Field(
        default="deterministic",
        description="Replaceable planner mode: 'deterministic' (offline demo) or 'openai_compatible'.",
    )
    llm_base_url: str = "https://api.example.invalid/v1"
    llm_model: str = "placeholder-model"
    llm_api_key: str = ""
    llm_timeout_seconds: float = 20.0


def get_settings(env_file: str | Path = ".env") -> Settings:
    """Load settings from optional .env file overridden by process environment."""
    values: dict[str, Any] = {}
    env_path = Path(env_file)
    if env_path.is_file():
        for k, v in dotenv_values(env_path).items():
            if v is not None:
                values[k.lower()] = v

    for field_name in Settings.model_fields:
        env_key = field_name.upper()
        if env_key in os.environ:
            values[field_name] = os.environ[env_key]

    return Settings(**values)
