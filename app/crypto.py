"""AES-256-GCM for the original inquiry message."""

import base64
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_KEY_BYTES = 32
_NONCE_BYTES = 12
_TAG_BYTES = 16


@dataclass(frozen=True)
class EncryptedMessage:
    nonce: str
    tag: str
    ciphertext: str


def encrypt_message(key: bytes, plaintext: str) -> EncryptedMessage:
    """Encrypt plaintext with a random 12-byte nonce.

    AESGCM returns ciphertext || tag. The tag is the last 16 bytes and is
    stored separately. nonce, tag, and ciphertext are standard base64.
    """
    _require_key(key)
    nonce = os.urandom(_NONCE_BYTES)
    blob = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    ciphertext = blob[:-_TAG_BYTES]
    tag = blob[-_TAG_BYTES:]
    return EncryptedMessage(
        nonce=_b64encode(nonce),
        tag=_b64encode(tag),
        ciphertext=_b64encode(ciphertext),
    )


def decrypt_message(key: bytes, encrypted: EncryptedMessage) -> str:
    """Restore the string previously produced by encrypt_message."""
    _require_key(key)
    nonce = _b64decode(encrypted.nonce)
    tag = _b64decode(encrypted.tag)
    ciphertext = _b64decode(encrypted.ciphertext)
    if len(nonce) != _NONCE_BYTES:
        raise ValueError("AES-256-GCM nonce must be exactly 12 bytes")
    if len(tag) != _TAG_BYTES:
        raise ValueError("AES-256-GCM tag must be exactly 16 bytes")
    blob = ciphertext + tag
    plaintext = AESGCM(key).decrypt(nonce, blob, None)
    return plaintext.decode("utf-8")


def _require_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != _KEY_BYTES:
        raise ValueError("AES-256-GCM key must be exactly 32 bytes")


def _b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64decode(value: str) -> bytes:
    return base64.b64decode(value, validate=True)
