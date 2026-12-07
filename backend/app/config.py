"""Runtime configuration loaded exclusively from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

# Load this backend's local configuration independent of the process working directory.
# Existing deployed environment variables always take precedence.
load_dotenv(Path(__file__).resolve().parents[1] / ".env")


def _as_bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _as_origins(value: str) -> list[str]:
    return [origin.strip() for origin in value.split(",") if origin.strip()]


@dataclass(frozen=True, slots=True)
class Settings:
    app_name: str = os.getenv("VEILSCAN_APP_NAME", "VeilScan API")
    environment: str = os.getenv("VEILSCAN_ENVIRONMENT", "development")
    debug: bool = _as_bool(os.getenv("VEILSCAN_DEBUG", "false"))
    database_url: str = os.getenv("VEILSCAN_DATABASE_URL", "sqlite:///./veilscan.db")
    host: str = os.getenv("VEILSCAN_HOST", "127.0.0.1")
    port: int = int(os.getenv("VEILSCAN_PORT", "8000"))
    max_upload_bytes: int = int(os.getenv("VEILSCAN_MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
    max_document_uncompressed_bytes: int = int(
        os.getenv("VEILSCAN_MAX_DOCUMENT_UNCOMPRESSED_BYTES", str(50 * 1024 * 1024))
    )
    groq_api_key: str | None = os.getenv("GROQ_API_KEY") or None
    # Configurable so deployments with access to a current Llama model may use it.
    # GPT-OSS 20B is Groq's currently supported developer-plan fallback.
    groq_model: str = os.getenv("GROQ_MODEL", "openai/gpt-oss-20b")
    groq_timeout_seconds: float = float(os.getenv("VEILSCAN_GROQ_TIMEOUT_SECONDS", "20"))
    temp_directory: str | None = os.getenv("VEILSCAN_TEMP_DIRECTORY") or None
    cors_origins: tuple[str, ...] = tuple(
        _as_origins(os.getenv("VEILSCAN_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"))
    )

    def temporary_directory_path(self) -> Path | None:
        if not self.temp_directory:
            return None
        path = Path(self.temp_directory).expanduser().resolve()
        path.mkdir(parents=True, exist_ok=True)
        return path


settings = Settings()
