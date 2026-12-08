"""Fresh breaker, sleeper, and temp audit file for each test."""

import base64
import os

# app.main calls create_app() at import, and load_settings() exits unless this
# decodes to 32 bytes. Set it before importing app.main. tests/__init__.py
# does the same for any earlier package import.
os.environ["AUDIT_ENCRYPTION_KEY"] = base64.b64encode(
    b"0123456789abcdef0123456789abcdef"
).decode("ascii")

import pytest

from app.audit import AuditLog
from app.breaker import CircuitBreaker
from app.config import Settings
from app.main import create_app
from tests.support import ENCRYPTION_KEY, FakeClock, RecordingSleeper


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def sleeper() -> RecordingSleeper:
    return RecordingSleeper()


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        encryption_key=ENCRYPTION_KEY,
        audit_log_path=str(tmp_path / "audit.json"),
        ai_delay_seconds=2.0,
        breaker_failure_threshold=3,
        breaker_cooldown_seconds=10.0,
    )


@pytest.fixture
def audit_log(settings: Settings) -> AuditLog:
    return AuditLog(settings.audit_log_path)


@pytest.fixture
def breaker(clock: FakeClock) -> CircuitBreaker:
    return CircuitBreaker(
        failure_threshold=3,
        cooldown_seconds=10.0,
        clock=clock,
    )


@pytest.fixture
def app(settings: Settings, breaker: CircuitBreaker, audit_log: AuditLog, sleeper: RecordingSleeper):
    return create_app(
        settings=settings,
        breaker=breaker,
        audit_log=audit_log,
        sleeper=sleeper,
    )
