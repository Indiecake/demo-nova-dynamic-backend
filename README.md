# Secure Inquiry Service

Single-process FastAPI service. `POST /secure-inquiry` redacts the message, waits on a mock AI call, and appends an encrypted audit record under `/data`.

## Encryption key

Generate a key:

```bash
openssl rand -base64 32
```

Copy the example env file and replace `replace-with-openssl-rand-base64-32` with that output:

```bash
cp .env.example .env
```

`.env` is gitignored. The process refuses to start if the key is missing or not 32 bytes after base64 decode.

## Run

```bash
docker compose up --build
```

Compose publishes port 8000, requires `AUDIT_ENCRYPTION_KEY`, stores the audit log at `/data/audit.json` on the `audit-data` volume, and runs one replica. The container runs one process: `uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1`.

## Examples

Health check (`GET /health` returns HTTP 200):

```bash
curl -sS -D - http://127.0.0.1:8000/health -o -
```

Successful inquiry. The call waits 2 seconds. The response answer is `Generated Answer`:

```bash
curl -sS -D - -X POST http://127.0.0.1:8000/secure-inquiry \
  -H "Content-Type: application/json" \
  -d "{\"userId\":\"user-1\",\"message\":\"hello\"}" \
  -o -
```

Expected body:

```json
{"answer":"Generated Answer","redactedMessage":"hello"}
```

Circuit breaker. Run this three times. Each request sends `X-Force-AI-Failure: true` and waits 2 seconds:

```bash
curl -sS -D - -X POST http://127.0.0.1:8000/secure-inquiry \
  -H "Content-Type: application/json" \
  -H "X-Force-AI-Failure: true" \
  -d "{\"userId\":\"user-1\",\"message\":\"hello\"}" \
  -o -
```

The fourth `POST` returns immediately with HTTP 503 and answer `Service Busy`:

```bash
curl -sS -D - -X POST http://127.0.0.1:8000/secure-inquiry \
  -H "Content-Type: application/json" \
  -d "{\"userId\":\"user-1\",\"message\":\"hello\"}" \
  -o -
```

Expected body:

```json
{"answer":"Service Busy","redactedMessage":"hello"}
```
