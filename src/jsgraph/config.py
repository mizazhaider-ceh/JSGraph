"""Runtime configuration (env prefix JSGRAPH_)."""
from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="JSGRAPH_", env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./jsgraph.db"
    # how many characters of source context to keep as evidence per match
    evidence_context: int = 160
    # cap a single file's size (bytes) that the analyzer will read
    max_file_bytes: int = 8 * 1024 * 1024
    api_host: str = "127.0.0.1"
    api_port: int = 8099
    echo_sql: bool = False


settings = Settings()
