"""Sensor configuration, read from ``HP_*`` environment variables."""

from pathlib import Path
from typing import Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Validated runtime settings with safe defaults."""

    model_config = SettingsConfigDict(env_prefix="HP_", frozen=True)

    bind_host: str = "127.0.0.1"
    ssh_enabled: bool = True
    ssh_port: int = Field(2222, ge=0, le=65535)
    ssh_version: str = Field("OpenSSH_9.6p1 Ubuntu-3ubuntu13", pattern=r"^[ -~]{1,200}$")
    ssh_max_auth_attempts: int = Field(6, ge=1, le=50)
    http_enabled: bool = True
    http_port: int = Field(8080, ge=0, le=65535)
    http_server_header: str = Field("nginx/1.24.0", pattern=r"^[ -~]{1,100}$")
    http_title: str = Field("Device Administration", max_length=100)
    https_port: int = Field(8443, ge=0, le=65535)
    tls_cert: Path | None = None
    tls_key: Path | None = None
    data_dir: Path = Path("var")
    max_connections: int = Field(200, ge=1, le=10_000)
    max_connections_per_ip: int = Field(10, ge=1)
    connections_per_minute_per_ip: int = Field(60, ge=1)
    session_timeout: float = Field(20.0, gt=0, le=600)
    spool_max_file_bytes: int = Field(10_000_000, ge=1_000)
    spool_max_files: int = Field(20, ge=2)
    fingerprint_key: SecretStr | None = None

    @model_validator(mode="after")
    def _check_pairs(self) -> Self:
        if (self.tls_cert is None) != (self.tls_key is None):
            raise ValueError("HP_TLS_CERT and HP_TLS_KEY must be set together")
        if self.fingerprint_key and len(self.fingerprint_key.get_secret_value()) < 32:
            raise ValueError("HP_FINGERPRINT_KEY must be at least 32 characters")
        return self
