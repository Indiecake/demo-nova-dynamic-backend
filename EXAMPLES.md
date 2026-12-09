# Examples

Manual checks against the service on port 8000, then the automated suite.

Start the service and leave it running:

```bash
docker compose up --build
```

Run the curls in the order below. The first inquiry has to succeed before the failure calls. After three failures the breaker stays open for 10 seconds, so send the last call right away.

If this process has already tripped the breaker, restart it first so the redaction call still returns `Generated Answer`:

```bash
docker compose restart
```

Use the fake values below. Do not put a real card, SSN, or email in the request, and keep `.env` off screen if you are recording.

## Health

```bash
curl -sS -D - http://127.0.0.1:8000/health -o -
```

HTTP 200 and `{"status":"ok"}`.

## Redaction

This call waits about 2 seconds.

```bash
curl -sS -D - -w "\ntime=%{time_total}s\n" -X POST http://127.0.0.1:8000/secure-inquiry \
  -H "Content-Type: application/json" \
  -d "{\"userId\":\"user-1\",\"message\":\"card 4111111111111111 ssn 123-45-6789 email ada@example.com\"}" \
  -o -
```

HTTP 200, `time` near 2 seconds, `"answer":"Generated Answer"`, and a `redactedMessage` containing `<REDACTED: CREDIT_CARD>`, `<REDACTED: SSN>`, and `<REDACTED: EMAIL>`.

## Three failures

Run this same command three times. Each call waits about 2 seconds.

```bash
curl -sS -D - -w "\ntime=%{time_total}s\n" -X POST http://127.0.0.1:8000/secure-inquiry \
  -H "Content-Type: application/json" \
  -H "X-Force-AI-Failure: true" \
  -d "{\"userId\":\"user-1\",\"message\":\"hello\"}" \
  -o -
```

Each response is HTTP 502 with `"answer":"AI request failed"`.

## Circuit open

Run this immediately after the third failure. It returns with almost no wait.

```bash
curl -sS -D - -w "\ntime=%{time_total}s\n" -X POST http://127.0.0.1:8000/secure-inquiry \
  -H "Content-Type: application/json" \
  -d "{\"userId\":\"user-1\",\"message\":\"hello\"}" \
  -o -
```

HTTP 503 and `"answer":"Service Busy"`.

## Audit log

The redacted text is stored in plaintext. The original message is stored as `nonce`, `tag`, and `ciphertext`.

Git Bash rewrites a leading `/data/...` into a Windows path (`C:/Program Files/Git/data/...`) before Docker sees it. `MSYS_NO_PATHCONV=1` keeps the container path intact. PowerShell and cmd do not need that prefix.

```bash
MSYS_NO_PATHCONV=1 docker compose exec secure-inquiry cat /data/audit.json
```

## Automated tests

From the repo root, with the packages in `requirements.txt` installed:

```bash
python -m pytest
```

`pytest.ini` points the run at `tests/` and turns on asyncio mode. The suite builds the app in-process. It does not call the container, and a fake sleeper and clock stand in for the 2-second AI wait and the 10-second cooldown.

| File | What it covers |
| --- | --- |
| `tests/test_sanitizer.py` | Card, SSN, and email redaction |
| `tests/test_audit_crypto.py` | Encrypt, append, read, and decrypt |
| `tests/test_secure_inquiry.py` | Health, success, forced failure, the breaker, validation, and a failed audit write |
