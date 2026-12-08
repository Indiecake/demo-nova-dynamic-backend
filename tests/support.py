"""Fake clock, immediate sleeper, and ASGI client helpers for the suite."""

import asyncio
import time

import httpx
from fastapi import FastAPI

# 32-byte key for apps built inside tests. Import of app.main still needs
# AUDIT_ENCRYPTION_KEY in the environment; that is set before the import.
ENCRYPTION_KEY = bytes(range(32))


class FakeClock:
    """Callable clock. Tests advance it instead of waiting out the cooldown."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class RecordingSleeper:
    """Records requested delays and returns without sleeping.

    ``arm`` holds later calls until the test sets the gate, so one half-open
    trial can stay in flight while another request is sent.
    """

    def __init__(self) -> None:
        self.delays: list[float] = []
        self._gate: asyncio.Event | None = None
        self._entered: asyncio.Event | None = None

    def arm(self, gate: asyncio.Event) -> asyncio.Event:
        entered = asyncio.Event()
        self._gate = gate
        self._entered = entered
        return entered

    async def __call__(self, delay: float) -> None:
        self.delays.append(delay)
        if self._entered is not None:
            self._entered.set()
        if self._gate is not None:
            await self._gate.wait()


def client_for(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    )


def assert_quick(started: float, limit: float = 1.0) -> None:
    elapsed = time.perf_counter() - started
    assert elapsed < limit, f"elapsed {elapsed:.3f}s; waited on a real delay"
