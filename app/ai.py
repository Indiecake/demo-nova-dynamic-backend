"""Mock AI call for the secure inquiry route."""

import asyncio
from collections.abc import Awaitable, Callable


class AIFailure(Exception):
    """Raised when the mock AI call is forced to fail."""


async def mock_ai(
    redacted_message: str,
    *,
    force_failure: bool,
    sleeper: Callable[[float], Awaitable[None]] | None = None,
    delay_seconds: float = 2.0,
) -> str:
    """Wait, then return ``Generated Answer`` or raise :class:`AIFailure`.

    ``redacted_message`` is accepted and unused. It is never logged.
    The sleeper runs before either outcome, including when ``force_failure`` is set.
    """
    # Callers pass the sanitized text. Drop it so it cannot be logged or forwarded.
    del redacted_message
    sleep = asyncio.sleep if sleeper is None else sleeper
    await sleep(delay_seconds)
    if force_failure:
        raise AIFailure
    return "Generated Answer"
