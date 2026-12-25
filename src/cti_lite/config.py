"""Settings, read from environment variables (prefix CTI_) or a .env file."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CTI_", env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://cti:cti@localhost:5432/cti"

    # Feed credentials. Never commit real values; set them in the environment.
    abusech_auth_key: str = ""
    otx_api_key: str = ""

    # HTTP client used by connectors
    http_timeout: float = 60.0
    feed_max_bytes: int = 200 * 1024 * 1024
    user_agent: str = "cti-lite/0.1"

    # API behaviour
    rate_limit_per_minute: int = 1200
    max_lookup_batch: int = 1000
    max_sync_page: int = 5000
    upload_max_bytes: int = 50 * 1024 * 1024

    # MCP DNS-rebinding protection: comma separated Host values. Empty disables the check,
    # which is fine behind a reverse proxy because every call needs a Bearer key.
    mcp_allowed_hosts: str = ""

    # UI cookie
    secure_cookies: bool = True

    # Worker
    worker_poll_seconds: float = 5.0
    decay_interval_hours: float = 24.0
    webhook_timeout: float = 10.0

    log_level: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    return Settings()
