"""AES-256-GCM values survive a temp audit file and decrypt to the original."""

from datetime import datetime, timezone

import pytest

from app.audit import AuditLog, AuditRecord
from app.crypto import EncryptedMessage, decrypt_message, encrypt_message
from app.sanitizer import sanitize


@pytest.mark.asyncio
async def test_encrypt_append_read_decrypt_round_trip(tmp_path) -> None:
    key = b"abcdefghijklmnopqrstuvwxyz012345"
    message = "Account 123-45-6789 card 4111-1111-1111-1111 mail ada@example.com"
    redacted = sanitize(message)
    assert redacted != message

    encrypted = encrypt_message(key, message)
    record = AuditRecord(
        timestamp=datetime(2026, 12, 8, tzinfo=timezone.utc).isoformat(),
        userId="user-7",
        redactedMessage=redacted,
        outcome="success",
        nonce=encrypted.nonce,
        tag=encrypted.tag,
        ciphertext=encrypted.ciphertext,
    )
    path = tmp_path / "audit.json"
    log = AuditLog(str(path))
    await log.append(record)

    stored = log.read_all()
    assert len(stored) == 1
    row = stored[0]
    assert row["userId"] == "user-7"
    assert row["redactedMessage"] == redacted
    assert row["outcome"] == "success"
    assert row["nonce"] == encrypted.nonce
    assert row["tag"] == encrypted.tag
    assert row["ciphertext"] == encrypted.ciphertext

    restored = decrypt_message(
        key,
        EncryptedMessage(
            nonce=row["nonce"],
            tag=row["tag"],
            ciphertext=row["ciphertext"],
        ),
    )
    assert restored == message

    text = path.read_text(encoding="utf-8")
    assert message not in text
    assert "123-45-6789" not in text
    assert "4111-1111-1111-1111" not in text
    assert "ada@example.com" not in text
