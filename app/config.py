"""Application settings loaded from environment / ``.env`` file."""

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration for the AI Log Analyzer."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    OLLAMA_BASE_URL: str = "http://localhost:11434"
    LLM_MODEL: str = "qwen4:35b-a3b-q4_K_M"
    OLLAMA_TIMEOUT: float = Field(default=120.0, gt=0)
    MAX_LOG_LINES: int = Field(default=50000, ge=1)
    CONTEXT_WINDOW_LINES: int = Field(default=8, ge=0)
    LOG_LEVEL: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    """Return cached settings (single instance per process)."""
    return Settings()
