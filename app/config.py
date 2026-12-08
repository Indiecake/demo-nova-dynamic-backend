"""Process settings loaded from the environment."""

import base64
import os
from dataclasses import dataclass

_KEY_ERROR = "AUDIT_ENCRYPTION_KEY must be a base64-encoded 32-byte key"


@dataclass(frozen=True)
class Settings:
    encryption_key: bytes
    audit_log_path: str
    ai_delay_seconds: float = 2.0
    breaker_failure_threshold: int = 3
    breaker_cooldown_seconds: float = 10.0

    def __post_init__(self) -> None:
        if len(self.encryption_key) != 32:
            raise ValueError("encryption_key must be exactly 32 bytes")


def load_settings() -> Settings:
    """Read AUDIT_ENCRYPTION_KEY and AUDIT_LOG_PATH. Never generates a key."""
    raw_key = os.environ.get("AUDIT_ENCRYPTION_KEY")
    if raw_key is None or raw_key.strip() == "":
        raise SystemExit(_KEY_ERROR)

    try:
        key = base64.b64decode(raw_key.strip(), validate=True)
    except (ValueError, TypeError):
        raise SystemExit(_KEY_ERROR) from None

    if len(key) != 32:
        raise SystemExit(_KEY_ERROR)

    audit_log_path = os.environ.get("AUDIT_LOG_PATH", "/data/audit.json")
    return Settings(encryption_key=key, audit_log_path=audit_log_path)
