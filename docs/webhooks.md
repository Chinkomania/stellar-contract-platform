# Signed webhook delivery

The platform delivers webhook events with HMAC-SHA256 signatures and bounded
retries. Registration is available at `/api/v1/webhooks` (see
[the API reference](API.md#webhook-subscriptions)); this page describes the
delivery contract that a registered endpoint receives. The delivery engine lives
in `observatory_platform::webhook_delivery`.

## Headers

Every attempt carries:

| Header | Meaning |
| ------ | ------- |
| `X-Observatory-Signature` | `sha256=<hex HMAC>` over `<timestamp>.<body>`. |
| `X-Observatory-Timestamp` | Unix timestamp in seconds used in the signature. |
| `X-Observatory-Delivery-Id` | Unique delivery id, identical across retries. |
| `X-Observatory-Event` | Event name, for example `scan.completed`. |
| `Content-Type` | `application/json`. |

The secret is never sent. Only the signature and timestamp are.

## Verify a delivery

The signed message is the decimal timestamp, a literal `.`, and the exact request
body bytes.

```python
import hashlib
import hmac

def verify(secret: str, timestamp: str, body: bytes, header: str) -> bool:
    provided = header.removeprefix("sha256=")
    message = timestamp.encode() + b"." + body
    expected = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    return hmac.compare_digest(provided, expected)

# Reject a timestamp outside your tolerance window to limit replay, even though
# the delivery id is stable across retries.
```

Verification rules:

1. Compare the signature in constant time.
2. Reject stale or future timestamps outside your tolerance (for example five
   minutes).
3. Deduplicate on `X-Observatory-Delivery-Id`; retries reuse the same id.

A tampered body, a changed timestamp, or the wrong secret fails verification.

## Retries

Retries are synchronous and bounded; no async runtime is required.

- `2xx` means delivered and stops immediately.
- `408`, `429`, and `5xx` are transient and retried.
- A transport error (including timeouts) is retried.
- Any other `4xx` is a permanent failure and is not retried.
- Backoff starts at the configured `initial_backoff`, doubles per attempt, and is
  capped by `max_backoff`. `max_attempts` is bounded to `1..=10`.

### `Retry-After`

A retryable response may include `Retry-After` as delta-seconds. The built-in
transport parses only a plain non-negative integer (HTTP-date forms and other
values are ignored) up to `MAX_RETRY_AFTER_SECS` (3600 seconds). The delivery
engine honors the hint only when it is at most the configured `max_backoff`;
otherwise it falls back to the exponential schedule. Oversized or malformed
values can therefore never extend a retry beyond the configured bound.

Each attempt records its signature timestamp, HTTP status or transport error,
the following retry time, the scheduled backoff, and any honored `Retry-After`
value. Every attempt is signed independently for its own timestamp and the same
payload; the delivery id and event stay identical across retries. Secrets and
payload bodies are never recorded in the outcome or logs. The final
`DeliveryOutcome` reports `delivered` or `failed` and lists every attempt;
exhausting the budget returns a failure outcome with the complete attempt list.

## Transport

The built-in `HttpTransport` handles `http://` loopback receivers so local tests
need no network access. Non-loopback plaintext delivery is opt-in
(`allow_insecure_http`) and is intended for a trusted TLS-terminating proxy.
HTTPS should be supplied by a TLS-capable `WebhookTransport` implementation.

Payloads are bounded to 256 KiB and event names to 128 bytes. Secrets are never
logged; `WebhookRegistration` redacts its secret in `Debug` output.
