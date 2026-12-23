"""Settings for the web application."""

from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class WebSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="HP_", frozen=True)

    database_url: SecretStr
    web_host: str = "127.0.0.1"
    web_port: int = Field(8000, ge=1, le=65535)
    web_allowed_hosts: str = "localhost,127.0.0.1"
    cookie_secure: bool = True
    session_idle_minutes: int = Field(30, ge=1)
    session_hours: int = Field(8, ge=1, le=168)
    retention_days: int = Field(30, ge=1, le=3650)
    rules_file: Path | None = None
