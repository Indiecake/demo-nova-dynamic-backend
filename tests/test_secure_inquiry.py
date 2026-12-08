"""HTTP coverage for POST /secure-inquiry and GET /health.

Each test builds an app through the fixtures: its own breaker, temp audit log,
and a sleeper that returns immediately. The fake clock stands in for the
10-second cooldown.
"""

import asyncio
import base64
import os
import time

# app.main calls create_app() at import, and load_settings() exits unless this
# decodes to 32 bytes. Set it before importing app.main.
os.environ["AUDIT_ENCRYPTION_KEY"] = base64.b64encode(
    b"0123456789abcdef0123456789abcdef"
).decode("ascii")

import pytest

from app.audit import AuditLog, AuditRecord
from app.breaker import CircuitBreaker
from app.config import Settings
from app.crypto import EncryptedMessage, decrypt_message
from app.main import create_app
from tests.support import ENCRYPTION_KEY, RecordingSleeper, assert_quick, client_for

USER_ID = "user-1"
MESSAGE = "Reach ada@example.com about 123-45-6789"
REDACTED = "Reach <REDACTED: EMAIL> about <REDACTED: SSN>"
SENTINEL = "raw-inquiry-secret-9f3c2a"
FORCE = {"X-Force-AI-Failure": "true"}
SERVICE_BUSY = "Service Busy"
AI_FAILED = "AI request failed"
GENERATED = "Generated Answer"


class FailingAuditLog(AuditLog):
    """Same store, with append able to raise before it writes."""

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self.fail = False

    async def append(self, record: AuditRecord) -> None:
        if self.fail:
            raise OSError("audit log unavailable")
        await super().append(record)


async def post(client, *, headers=None, message: str = MESSAGE, user_id: str = USER_ID):
    return await client.post(
        "/secure-inquiry",
        json={"userId": user_id, "message": message},
        headers=headers,
    )


async def test_success_returns_generated_answer(app, sleeper, audit_log, settings, breaker) -> None:
    started = time.perf_counter()
    async with client_for(app) as client:
        response = await post(client)
    assert_quick(started)

    assert response.status_code == 200
    assert response.json() == {"answer": GENERATED, "redactedMessage": REDACTED}
    assert sleeper.delays == [2.0]
    assert app.state.sleeper is sleeper
    assert app.state.breaker is breaker
    assert app.state.audit_log is audit_log

    rows = audit_log.read_all()
    assert len(rows) == 1
    assert rows[0]["outcome"] == "success"
    assert rows[0]["userId"] == USER_ID
    assert rows[0]["redactedMessage"] == REDACTED
    restored = decrypt_message(
        settings.encryption_key,
        EncryptedMessage(
            nonce=rows[0]["nonce"],
            tag=rows[0]["tag"],
            ciphertext=rows[0]["ciphertext"],
        ),
    )
    assert restored == MESSAGE


@pytest.mark.parametrize("header_value", ["true", "TRUE", "True"])
async def test_force_ai_failure_header_returns_502(app, sleeper, header_value: str) -> None:
    started = time.perf_counter()
    async with client_for(app) as client:
        response = await post(client, headers={"X-Force-AI-Failure": header_value})
    assert_quick(started)

    assert response.status_code == 502
    assert response.json() == {"answer": AI_FAILED, "redactedMessage": REDACTED}
    assert sleeper.delays == [2.0]


async def test_three_failures_then_fourth_skips_the_sleeper(app, sleeper, audit_log, breaker) -> None:
    started = time.perf_counter()
    async with client_for(app) as client:
        for _ in range(3):
            failed = await post(client, headers=FORCE)
            assert failed.status_code == 502
            assert failed.json()["answer"] == AI_FAILED
        assert breaker._failure_count == 3
        assert breaker._is_closed is False

        blocked = await post(client)
    assert_quick(started)

    assert blocked.status_code == 503
    assert blocked.json() == {"answer": SERVICE_BUSY, "redactedMessage": REDACTED}
    assert sleeper.delays == [2.0, 2.0, 2.0]
    assert [row["outcome"] for row in audit_log.read_all()] == [
        "ai_failure",
        "ai_failure",
        "ai_failure",
        "circuit_open",
    ]


async def test_success_resets_the_failure_streak(app, sleeper, breaker) -> None:
    started = time.perf_counter()
    async with client_for(app) as client:
        for _ in range(2):
            failed = await post(client, headers=FORCE)
            assert failed.status_code == 502
        assert breaker._failure_count == 2
        assert breaker._is_closed is True

        ok = await post(client)
        assert ok.status_code == 200
        assert ok.json()["answer"] == GENERATED
        assert breaker._failure_count == 0
        assert breaker._is_closed is True

        for _ in range(3):
            failed = await post(client, headers=FORCE)
            assert failed.status_code == 502
        assert breaker._failure_count == 3
        assert breaker._is_closed is False

        blocked = await post(client)
    assert_quick(started)

    assert blocked.status_code == 503
    assert blocked.json()["answer"] == SERVICE_BUSY
    # Two failures, one success, three new failures. The 503 does not sleep.
    assert sleeper.delays == [2.0] * 6


async def test_half_open_trial_and_concurrent_request(app, sleeper, clock, breaker, audit_log) -> None:
    async with client_for(app) as primary, client_for(app) as other:
        started = time.perf_counter()
        for _ in range(3):
            failed = await post(primary, headers=FORCE)
            assert failed.status_code == 502
        assert_quick(started)
        assert breaker._is_closed is False
        assert breaker._opened_at == 0.0

        clock.advance(10)
        release = asyncio.Event()
        entered = sleeper.arm(release)
        trial_task = asyncio.create_task(post(primary))
        try:
            try:
                await asyncio.wait_for(entered.wait(), timeout=2)
            except TimeoutError:
                pytest.fail(f"trial did not reach the sleeper; delays={sleeper.delays}")
            assert sleeper.delays == [2.0] * 4
            try:
                blocked = await asyncio.wait_for(post(other), timeout=2)
            except TimeoutError:
                pytest.fail(
                    f"concurrent request waited on the sleeper; delays={sleeper.delays}"
                )
            assert not trial_task.done()
            assert blocked.status_code == 503
            assert blocked.json() == {
                "answer": SERVICE_BUSY,
                "redactedMessage": REDACTED,
            }
            assert sleeper.delays == [2.0] * 4
        finally:
            release.set()
            trial = await asyncio.wait_for(trial_task, timeout=2)

    assert trial.status_code == 200
    assert trial.json()["answer"] == GENERATED
    assert sleeper.delays == [2.0] * 4
    assert breaker._is_closed is True
    assert breaker._failure_count == 0
    assert [row["outcome"] for row in audit_log.read_all()] == [
        "ai_failure",
        "ai_failure",
        "ai_failure",
        "circuit_open",
        "success",
    ]


async def test_failed_trial_restarts_the_cooldown(app, sleeper, clock, breaker) -> None:
    started = time.perf_counter()
    async with client_for(app) as client:
        for _ in range(3):
            failed = await post(client, headers=FORCE)
            assert failed.status_code == 502
        assert breaker._failure_count == 3
        assert breaker._is_closed is False
        assert breaker._opened_at == 0.0

        clock.advance(10)
        trial = await post(client, headers=FORCE)
        assert trial.status_code == 502
        assert trial.json()["answer"] == AI_FAILED
        assert sleeper.delays == [2.0] * 4
        assert breaker._is_closed is False
        assert breaker._failure_count == 3
        assert breaker._opened_at == 10.0

        during = await post(client)
        assert during.status_code == 503
        assert during.json()["answer"] == SERVICE_BUSY
        assert sleeper.delays == [2.0] * 4

        clock.advance(10)
        retrial = await post(client, headers=FORCE)
        assert retrial.status_code == 502
        assert retrial.json()["answer"] == AI_FAILED
        assert sleeper.delays == [2.0] * 5
        assert breaker._opened_at == 20.0
    assert_quick(started)


@pytest.mark.parametrize(
    ("payload", "field"),
    [
        pytest.param(
            {"userId": "   ", "message": SENTINEL, "trace": SENTINEL},
            "userId",
            id="blank-user-id",
        ),
        pytest.param(
            {"userId": "", "message": SENTINEL, "trace": SENTINEL},
            "userId",
            id="empty-user-id",
        ),
        pytest.param(
            {"message": SENTINEL, "trace": SENTINEL},
            "userId",
            id="missing-user-id",
        ),
        pytest.param(
            {"userId": 99, "message": SENTINEL, "trace": SENTINEL},
            "userId",
            id="non-string-user-id",
        ),
        pytest.param(
            {"userId": None, "message": SENTINEL, "trace": SENTINEL},
            "userId",
            id="null-user-id",
        ),
        pytest.param(
            {"userId": "user-1", "message": " \t ", "trace": SENTINEL},
            "message",
            id="blank-message",
        ),
        pytest.param(
            {"userId": "user-1", "message": "", "trace": SENTINEL},
            "message",
            id="empty-message",
        ),
        pytest.param(
            {"userId": "user-1", "trace": SENTINEL},
            "message",
            id="missing-message",
        ),
        pytest.param(
            {"userId": "user-1", "message": {"text": SENTINEL}, "trace": SENTINEL},
            "message",
            id="non-string-message",
        ),
        pytest.param(
            {"userId": "user-1", "message": None, "trace": SENTINEL},
            "message",
            id="null-message",
        ),
    ],
)
async def test_invalid_body_is_422_without_message_or_audit(
    app, audit_log, sleeper, breaker, payload: dict, field: str
) -> None:
    started = time.perf_counter()
    async with client_for(app) as client:
        response = await client.post("/secure-inquiry", json=payload)
    assert_quick(started)

    assert response.status_code == 422
    assert response.json() == {"detail": [field]}
    assert SENTINEL not in response.text
    assert audit_log.read_all() == []
    assert sleeper.delays == []
    assert breaker._failure_count == 0
    assert breaker._is_closed is True


async def test_health_does_not_append_an_audit_record(app, audit_log, sleeper) -> None:
    async with client_for(app) as client:
        before = await client.get("/health")
        assert before.status_code == 200
        assert before.json() == {"status": "ok"}
        assert audit_log.read_all() == []
        assert sleeper.delays == []

        created = await post(client)
        assert created.status_code == 200
        assert len(audit_log.read_all()) == 1

        after = await client.get("/health")
        assert after.status_code == 200
        assert after.json() == {"status": "ok"}
        assert len(audit_log.read_all()) == 1
        assert sleeper.delays == [2.0]


async def test_audit_write_failure_leaves_the_breaker_unchanged(tmp_path, clock, sleeper: RecordingSleeper) -> None:
    path = tmp_path / "audit.json"
    audit = FailingAuditLog(str(path))
    settings = Settings(
        encryption_key=ENCRYPTION_KEY,
        audit_log_path=str(path),
        ai_delay_seconds=2.0,
    )
    breaker = CircuitBreaker(failure_threshold=3, cooldown_seconds=10.0, clock=clock)
    app = create_app(
        settings=settings,
        breaker=breaker,
        audit_log=audit,
        sleeper=sleeper,
    )

    started = time.perf_counter()
    async with client_for(app) as client:
        for _ in range(2):
            failed = await post(client, headers=FORCE)
            assert failed.status_code == 502
        assert app.state.breaker._failure_count == 2
        assert app.state.breaker._is_closed is True
        assert app.state.breaker._opened_at is None
        assert app.state.breaker._trial_in_flight is False

        audit.fail = True
        broken = await post(client, headers=FORCE)
        assert broken.status_code == 500
        assert broken.json() == {"detail": "Audit log unavailable"}
        assert MESSAGE not in broken.text
        assert SENTINEL not in broken.text
        # The forced call slept, then the write failed, so the count stays at 2.
        assert sleeper.delays == [2.0, 2.0, 2.0]
        assert app.state.breaker._failure_count == 2
        assert app.state.breaker._is_closed is True
        assert app.state.breaker._opened_at is None
        assert app.state.breaker._trial_in_flight is False
        assert len(audit.read_all()) == 2

        audit.fail = False
        follow = await post(client, headers=FORCE)
        assert follow.status_code == 502
        assert follow.json()["answer"] == AI_FAILED
        assert sleeper.delays == [2.0, 2.0, 2.0, 2.0]
        assert app.state.breaker._failure_count == 3
        assert app.state.breaker._is_closed is False
    assert_quick(started)
