"""In-memory circuit breaker shared by one secure-inquiry process."""

import contextvars
import itertools
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum


class Decision(Enum):
    """Whether the caller may invoke the mock AI."""

    CALL = "CALL"
    SHORT_CIRCUIT = "SHORT_CIRCUIT"


@dataclass(frozen=True)
class _Snapshot:
    """Breaker state captured before a claim mutates it."""

    is_closed: bool
    failure_count: int
    opened_at: float | None
    trial_in_flight: bool
    trial_token: int | None


@dataclass(frozen=True)
class _Claim:
    """One ``claim`` paired with the task that made it.

    ``apply_closed_rules`` is set for a call taken while the breaker was closed.
    ``trial_token`` is set only for the single caller that acquired the trial.
    """

    apply_closed_rules: bool
    trial_token: int | None
    snapshot: _Snapshot


# Task-local map of breaker id -> claim. Commit and abort in the same task
# finish that claim; another task's claim stays put.
_CLAIM_CONTEXT: contextvars.ContextVar[dict[int, _Claim] | None] = contextvars.ContextVar(
    "secure_inquiry_circuit_breaker_claim",
    default=None,
)
_BREAKER_IDS = itertools.count()


class CircuitBreaker:
    """Consecutive-failure breaker with a single half-open trial.

    Keep one instance per process. State lives only in memory.

    ``claim`` is synchronous. Closed calls do not change the failure count.
    The count advances only while closed; at ``failure_threshold`` the breaker
    opens and records the clock time. During the cooldown, and while one trial
    is already in flight, ``claim`` returns :attr:`Decision.SHORT_CIRCUIT`.

    A successful trial closes the breaker and clears the count. A failed trial
    stays open, restarts the cooldown, and does not count to the threshold again.
    ``abort`` restores the matching claim, including releasing a trial, and does
    not change the failure count.
    """

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        cooldown_seconds: float = 10.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._cooldown_seconds = cooldown_seconds
        self._clock = time.monotonic if clock is None else clock
        self._lock = threading.Lock()
        self._context_key = next(_BREAKER_IDS)
        self._failure_count = 0
        self._is_closed = True
        self._opened_at: float | None = None
        self._trial_in_flight = False
        self._trial_token: int | None = None
        self._next_token = 0

    def claim(self) -> Decision:
        """Return whether this caller may invoke the AI. Does not await."""
        with self._lock:
            snapshot = self._snapshot()
            if self._trial_in_flight:
                self._remember(_Claim(False, None, snapshot))
                return Decision.SHORT_CIRCUIT
            if self._is_closed:
                self._remember(_Claim(True, None, snapshot))
                return Decision.CALL
            opened_at = self._opened_at
            now = self._clock()
            if opened_at is not None and now < opened_at + self._cooldown_seconds:
                self._remember(_Claim(False, None, snapshot))
                return Decision.SHORT_CIRCUIT
            token = self._next_token
            self._next_token += 1
            self._trial_in_flight = True
            self._trial_token = token
            self._remember(_Claim(False, token, snapshot))
            return Decision.CALL

    def commit_success(self) -> None:
        """Record a success for the claim in this task."""
        with self._lock:
            claim = self._forget()
            if self._owns_trial(claim):
                self._is_closed = True
                self._failure_count = 0
                self._opened_at = None
                self._trial_in_flight = False
                self._trial_token = None
            elif claim is not None and claim.apply_closed_rules and self._is_closed:
                self._failure_count = 0

    def commit_failure(self) -> None:
        """Record an AI failure for the claim in this task."""
        with self._lock:
            claim = self._forget()
            if self._owns_trial(claim):
                self._is_closed = False
                self._opened_at = self._clock()
                self._trial_in_flight = False
                self._trial_token = None
                return
            if claim is not None and claim.apply_closed_rules and self._is_closed:
                self._failure_count += 1
                if self._failure_count >= self._failure_threshold:
                    self._is_closed = False
                    self._opened_at = self._clock()
                    self._trial_in_flight = False
                    self._trial_token = None

    def abort(self) -> None:
        """Undo this task's claim after a failed audit write.

        A closed or short-circuited claim did not mutate the breaker, so the
        failure count and open time stay as they are. A claimed trial is
        released and the pre-claim open time is restored.
        """
        with self._lock:
            claim = self._forget()
            if claim is None or not self._owns_trial(claim):
                return
            prior = claim.snapshot
            self._is_closed = prior.is_closed
            self._opened_at = prior.opened_at
            self._trial_in_flight = prior.trial_in_flight
            self._trial_token = prior.trial_token

    def _owns_trial(self, claim: _Claim | None) -> bool:
        return (
            claim is not None
            and claim.trial_token is not None
            and claim.trial_token == self._trial_token
            and self._trial_in_flight
        )

    def _snapshot(self) -> _Snapshot:
        return _Snapshot(
            is_closed=self._is_closed,
            failure_count=self._failure_count,
            opened_at=self._opened_at,
            trial_in_flight=self._trial_in_flight,
            trial_token=self._trial_token,
        )

    def _remember(self, claim: _Claim) -> None:
        current = _CLAIM_CONTEXT.get()
        updated = dict(current) if current else {}
        updated[self._context_key] = claim
        _CLAIM_CONTEXT.set(updated)

    def _forget(self) -> _Claim | None:
        current = _CLAIM_CONTEXT.get()
        if not current or self._context_key not in current:
            return None
        updated = dict(current)
        claim = updated.pop(self._context_key)
        _CLAIM_CONTEXT.set(updated if updated else None)
        return claim
