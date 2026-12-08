"""FastAPI routes for the secure inquiry service."""

import logging
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.ai import AIFailure, mock_ai
from app.audit import AuditLog, AuditRecord
from app.breaker import CircuitBreaker, Decision
from app.config import Settings, load_settings
from app.crypto import encrypt_message
from app.sanitizer import sanitize
from app.schemas import InquiryRequest, InquiryResponse

logger = logging.getLogger(__name__)

_ANSWER_AI_FAILURE = "AI request failed"
_ANSWER_CIRCUIT_OPEN = "Service Busy"
_AUDIT_UNAVAILABLE = "Audit log unavailable"
_STATUS = {
    "success": 200,
    "ai_failure": 502,
    "circuit_open": 503,
}
# Location prefixes FastAPI adds. They are not inquiry fields.
_LOC_PREFIXES = frozenset({"body", "query", "path", "header", "cookie"})


def create_app(
    settings: Settings | None = None,
    breaker: CircuitBreaker | None = None,
    audit_log: AuditLog | None = None,
    sleeper: Callable[[float], Awaitable[None]] | None = None,
) -> FastAPI:
    """Build the app, filling omitted dependencies from ``load_settings()``.

    ``sleeper`` is left as given, including None, so ``mock_ai`` uses
    ``asyncio.sleep`` unless a test injects a sleeper. The same objects are
    stored on ``app.state`` for tests.
    """
    if settings is None:
        settings = load_settings()
    if breaker is None:
        breaker = CircuitBreaker(
            failure_threshold=settings.breaker_failure_threshold,
            cooldown_seconds=settings.breaker_cooldown_seconds,
        )
    if audit_log is None:
        audit_log = AuditLog(settings.audit_log_path)

    app = FastAPI()
    app.state.settings = settings
    app.state.breaker = breaker
    app.state.audit_log = audit_log
    app.state.sleeper = sleeper

    @app.exception_handler(RequestValidationError)
    async def handle_request_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Field names only. Never echo exc.body, input values, or messages.
        return JSONResponse(status_code=422, content={"detail": _field_names(exc)})

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/secure-inquiry")
    async def secure_inquiry(request: Request, inquiry: InquiryRequest) -> JSONResponse:
        settings = request.app.state.settings
        breaker = request.app.state.breaker
        audit_log = request.app.state.audit_log
        sleeper = request.app.state.sleeper

        redacted = sanitize(inquiry.message)
        encrypted = encrypt_message(settings.encryption_key, inquiry.message)

        decision = breaker.claim()
        settled = False
        try:
            if decision == Decision.CALL:
                try:
                    answer = await mock_ai(
                        redacted,
                        force_failure=_forces_ai_failure(request),
                        sleeper=sleeper,
                        delay_seconds=settings.ai_delay_seconds,
                    )
                except AIFailure:
                    outcome = "ai_failure"
                    answer = _ANSWER_AI_FAILURE
                else:
                    outcome = "success"
            else:
                outcome = "circuit_open"
                answer = _ANSWER_CIRCUIT_OPEN

            # userId and outcome only. The raw and redacted message stay out.
            logger.info("userId=%s outcome=%s", inquiry.userId, outcome)

            record = AuditRecord(
                timestamp=datetime.now(timezone.utc).isoformat(),
                userId=inquiry.userId,
                redactedMessage=redacted,
                outcome=outcome,
                nonce=encrypted.nonce,
                tag=encrypted.tag,
                ciphertext=encrypted.ciphertext,
            )
            try:
                await audit_log.append(record)
            except Exception:
                return JSONResponse(
                    status_code=500,
                    content={"detail": _AUDIT_UNAVAILABLE},
                )

            if decision == Decision.CALL and outcome == "success":
                breaker.commit_success()
                settled = True
            elif decision == Decision.CALL and outcome == "ai_failure":
                breaker.commit_failure()
                settled = True

            body = InquiryResponse(answer=answer, redactedMessage=redacted)
            return JSONResponse(status_code=_STATUS[outcome], content=body.model_dump())
        finally:
            # A CALL that did not commit must release its claim, including a
            # half-open trial. abort leaves the failure count and open time
            # unchanged. SHORT_CIRCUIT claims are not committed or aborted.
            if decision == Decision.CALL and not settled:
                breaker.abort()

    return app


def _forces_ai_failure(request: Request) -> bool:
    value = request.headers.get("X-Force-AI-Failure")
    return value is not None and value.lower() == "true"


def _field_names(exc: RequestValidationError) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for error in exc.errors():
        location = error.get("loc", ())
        field_name = next(
            (
                part
                for part in location
                if isinstance(part, str) and part not in _LOC_PREFIXES
            ),
            None,
        )
        if field_name is None or field_name in seen:
            continue
        seen.add(field_name)
        names.append(field_name)
    return names


app = create_app()
