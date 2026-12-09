# Prompt log

Append-only history of how humans directed the AI on this project.

## 2026-12-08

The human asked to set the secure-inquiry requirements from AGENTS.md, confirmed the spec, and asked to build it.

1. Added `requirements.txt`, `.gitignore`, `app/__init__.py`, `app/config.py`, and `app/schemas.py`. `config.load_settings` reads `AUDIT_ENCRYPTION_KEY` and `AUDIT_LOG_PATH` and exits if the key is missing or not 32 decoded bytes. `schemas.InquiryRequest` and `InquiryResponse` define the body and the answer/redactedMessage response.
2. Added `app/sanitizer.py` with `sanitize(message)` that redacts Luhn-valid cards, dashed or bare 9-digit SSNs, and ASCII emails.
3. Added `app/crypto.py` (`encrypt_message` / `decrypt_message`, AES-256-GCM, base64 nonce, tag, and ciphertext) and `app/audit.py` (`AuditLog.append` under an `asyncio.Lock`, temp file plus `os.replace`, `read_all`).
4. Added `app/ai.py` (`mock_ai` waits via an injected sleeper, returns "Generated Answer", or raises `AIFailure`) and `app/breaker.py` (`CircuitBreaker.claim`, `commit_success`, `commit_failure`, `abort`, injected clock).
5. Added `Dockerfile`, `docker-compose.yml`, `.env.example`, and `README.md`. Docker was not started.
6. Added `app/main.py` with `create_app`, `GET /health`, and `POST /secure-inquiry`. The breaker, audit log, and sleeper are stored on `app.state`.
7. Added the pytest suite and ran `python -m pytest` from the repo root: 29 passed, 0 failed, 0.61s. No application modules were changed by the test run. A fake clock and sleeper were used so the run did not wait 2 seconds or 10 seconds.
8. Created `PROMPT_LOG.md`. This edit replaces that first contract summary with this action log, at the human's request.
9. The human reported a problem reading the audit log. `docker compose exec ... cat /data/audit.json` from Git Bash was rewritten to `C:/Program Files/Git/data/audit.json`. The file inside the container was intact. `EXAMPLES.md` now prefixes that command with `MSYS_NO_PATHCONV=1`.
