"""Runtime configuration, loaded from environment variables."""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass, field


def _env_bool(source: Mapping[str, str], name: str, default: bool = False) -> bool:
    raw = source.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_networks(source: Mapping[str, str], name: str) -> tuple[str, ...]:
    raw = source.get(name) or ""
    values = tuple(item.strip() for item in raw.split(",") if item.strip())
    for item in values:
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise ValueError(
                f"{name} must be a comma-separated list of IP addresses or CIDR ranges"
            ) from exc
    return values


def _env_int(
    source: Mapping[str, str], name: str, default: int, *, minimum: int = 1
) -> int:
    raw = source.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if value < minimum:
        raise ValueError(f"{name} must be at least {minimum}")
    return value


def _env_float(source: Mapping[str, str], name: str, default: float) -> float:
    import math

    raw = source.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a number") from exc
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive number")
    return value


def _load_dotenv() -> None:
    """Load .env from the current working directory for native installs.

    An explicit path is used because the library's default search walks up from the
    module location, which can pick up a different project's file.
    """
    try:
        from dotenv import load_dotenv
    except ImportError:  # pragma: no cover - optional at runtime
        return
    load_dotenv(dotenv_path=os.path.join(os.getcwd(), ".env"), override=False)


@dataclass
class Settings:
    database_path: str = "var/memoryguard.db"
    secret_key: str = ""
    admin_email: str = "admin@memoryguard.local"
    admin_password: str = ""
    admin_name: str = "MemoryGuard Admin"
    seed_demo: bool = False
    demo_api_keys: dict[str, str] = field(default_factory=dict)
    cookie_secure: bool = False
    session_hours: int = 12
    max_content_chars: int = 32768
    max_request_bytes: int = 1_048_576
    rate_limit_writes_per_minute: int = 120
    rate_limit_reads_per_minute: int = 300
    rate_limit_login_per_5_minutes: int = 10
    trusted_proxies: tuple[str, ...] = ()
    embedding_model: str = "BAAI/bge-small-en-v1.5"
    embedding_cache_dir: str | None = None
    llm_api_key: str = ""
    llm_base_url: str = "https://api.openai.com/v1"
    llm_model: str = "gpt-4o-mini"
    llm_timeout_seconds: float = 15.0
    log_level: str = "INFO"

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Settings:
        if env is None:
            _load_dotenv()
            source: Mapping[str, str] = os.environ
        else:
            source = env
        get = lambda name, default="": source.get(name, default) or default
        demo_keys = {
            "northwind-legal": get("MEMORYGUARD_DEMO_KEY_NORTHWIND"),
            "vertex-dental": get("MEMORYGUARD_DEMO_KEY_VERTEX"),
            "harborline-logistics": get("MEMORYGUARD_DEMO_KEY_HARBORLINE"),
        }
        return cls(
            database_path=get("MEMORYGUARD_DATABASE_PATH", "var/memoryguard.db"),
            secret_key=get("MEMORYGUARD_SECRET_KEY"),
            admin_email=get("MEMORYGUARD_ADMIN_EMAIL", "admin@memoryguard.local")
            .strip()
            .lower(),
            admin_password=get("MEMORYGUARD_ADMIN_PASSWORD"),
            admin_name=get("MEMORYGUARD_ADMIN_NAME", "MemoryGuard Admin").strip()
            or "MemoryGuard Admin",
            seed_demo=_env_bool(source, "MEMORYGUARD_SEED_DEMO", False),
            demo_api_keys={
                slug: key.strip() for slug, key in demo_keys.items() if key.strip()
            },
            cookie_secure=_env_bool(source, "MEMORYGUARD_COOKIE_SECURE", False),
            session_hours=_env_int(source, "MEMORYGUARD_SESSION_HOURS", 12),
            max_content_chars=_env_int(source, "MEMORYGUARD_MAX_CONTENT_CHARS", 32768),
            max_request_bytes=_env_int(
                source, "MEMORYGUARD_MAX_REQUEST_BYTES", 1_048_576
            ),
            rate_limit_writes_per_minute=_env_int(
                source, "MEMORYGUARD_RATE_LIMIT_WRITES_PER_MINUTE", 120
            ),
            rate_limit_reads_per_minute=_env_int(
                source, "MEMORYGUARD_RATE_LIMIT_READS_PER_MINUTE", 300
            ),
            rate_limit_login_per_5_minutes=_env_int(
                source, "MEMORYGUARD_RATE_LIMIT_LOGIN_PER_5_MINUTES", 10
            ),
            trusted_proxies=_env_networks(source, "MEMORYGUARD_TRUSTED_PROXIES"),
            embedding_model=get(
                "MEMORYGUARD_EMBEDDING_MODEL", "BAAI/bge-small-en-v1.5"
            ),
            embedding_cache_dir=get("MEMORYGUARD_EMBEDDING_CACHE_DIR") or None,
            llm_api_key=get("MEMORYGUARD_LLM_API_KEY"),
            llm_base_url=get(
                "MEMORYGUARD_LLM_BASE_URL", "https://api.openai.com/v1"
            ).rstrip("/"),
            llm_model=get("MEMORYGUARD_LLM_MODEL", "gpt-4o-mini"),
            llm_timeout_seconds=_env_float(
                source, "MEMORYGUARD_LLM_TIMEOUT_SECONDS", 15.0
            ),
            log_level=get("MEMORYGUARD_LOG_LEVEL", "INFO").upper(),
        )

    @property
    def llm_enabled(self) -> bool:
        return bool(self.llm_api_key and self.llm_model and self.llm_base_url)

    def require_valid_secret(self) -> None:
        if self.secret_key == "__SECRET__":
            raise RuntimeError(
                "MEMORYGUARD_SECRET_KEY is still the placeholder from .env.example. "
                "Set a random string of at least 32 characters, or run "
                "scripts/install.sh or scripts/install.ps1."
            )
        if len(self.secret_key) < 32:
            raise RuntimeError(
                "MEMORYGUARD_SECRET_KEY is missing or shorter than 32 characters. "
                "Run scripts/install.sh or scripts/install.ps1 to generate a .env file."
            )
