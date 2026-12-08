"""Locked, atomic JSON audit log. Records never include the plaintext message."""

import asyncio
import json
import os
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

_OUTCOMES = frozenset({"success", "ai_failure", "circuit_open"})


@dataclass
class AuditRecord:
    timestamp: str
    userId: str
    redactedMessage: str
    outcome: str
    nonce: str
    tag: str
    ciphertext: str

    def __post_init__(self) -> None:
        if self.outcome not in _OUTCOMES:
            raise ValueError(
                "outcome must be one of: success, ai_failure, circuit_open"
            )


class AuditLog:
    def __init__(self, path: str) -> None:
        self._path = path
        self._lock = asyncio.Lock()

    async def append(self, record: AuditRecord) -> None:
        entry = asdict(record)
        async with self._lock:
            records = self._read_array()
            records.append(entry)
            self._replace_array(records)

    def read_all(self) -> list[dict]:
        return self._read_array()

    def _read_array(self) -> list[dict]:
        path = Path(self._path)
        if not path.is_file():
            return []
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError("Audit log must contain a JSON array")
        return data

    def _replace_array(self, records: list[dict]) -> None:
        path = Path(self._path)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
        )
        replaced = False
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                json.dump(records, handle, ensure_ascii=False)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, path)
            replaced = True
        finally:
            if not replaced:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
