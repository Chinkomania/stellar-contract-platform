# Python client

Typed Python client for the Observatory REST API. It uses only the Python
standard library (`urllib`, `dataclasses`, `typing`), so it works without
installing any runtime dependencies and needs Python 3.9 or newer.

```python
from observatory_client import ObservatoryClient, ApiError

client = ObservatoryClient(
    base_url="http://127.0.0.1:8080",
    api_key="sco_<id>_<secret>",
    timeout=10.0,
    max_retries=2,
)

wasm = open("contract.wasm", "rb").read()
try:
    report = client.inspect(wasm, security=True)
    print(report.wasm.artifact_sha256)
    assessment = client.compatibility(wasm, wasm, policy="strict")
    print(assessment.status, assessment.policy.rules)
except ApiError as error:
    print(error.status, error.code, error.message)
```

Methods: `health`, `readiness`, `version`, `error_catalog`, `inspect`, `spec`,
`diff`, `compatibility`, `fingerprint`, `security`, `events`, `create_job`,
`list_jobs`, `get_job`, `cancel_job`, `create_key`, `list_keys`, `revoke_key`,
`create_webhook`, `list_webhooks`, `get_webhook`, `update_webhook`,
`delete_webhook`, and `list_audit_events`.

- **Authentication**: `api_key` is sent as `X-API-Key`; it is never logged.
- **Timeouts**: `timeout` seconds per attempt, default 30. A timed-out request
  raises `TimeoutError`.
- **Retries**: `max_retries` (default 2) retries transient transport failures,
  timeouts, and retryable HTTP statuses (`408`, `429`, `5xx`) with exponential
  backoff. `Retry-After` is honored for HTTP errors. Non-retryable errors such
  as `400`, `401`, and `403` fail immediately.
- **Typed errors**: `ApiError` carries `status` and the stable API `code`
  (`unauthorized`, `forbidden`, `rate_limited`, `wasm`, `rpc`, and so on; unknown
  codes from newer servers are preserved verbatim), plus `message`, optional
  `rpc_kind`/`rpc_code`, and `request_id`. Transport, timeout, decode, response
  size, and configuration failures have their own classes extending
  `ObservatoryError`.
- **Typed models**: requests and responses are dataclasses mirroring the
  published JSON Schemas and OpenAPI document under `docs/schemas/`. List
  endpoints return `Page[T]` with `items`, `count`, `has_more`, and
  `next_cursor`. Unknown response fields are ignored for additive compatibility.
- **Bounds**: artifacts larger than 64 MiB are rejected before encoding, and
  response bodies are capped at 8 MiB by default.

## Example

With a local API running (`stellar-contract-platform api serve --bind
127.0.0.1:8080 --key developer:sco_demo_secret`):

```bash
PYTHONPATH=sdks/python/src python sdks/python/examples/inspect.py \
  http://127.0.0.1:8080 sco_demo_secret fixtures/compat/head.wasm
```

## Tests

```bash
cd sdks/python
python -m unittest discover -s tests -v
```

The unit tests use a loopback mock HTTP server and need no network. The live
tests start a real `stellar-contract-platform api serve` process on loopback
and round-trip the endpoints. They use `OBSERVATORY_CLI` if set, otherwise
`target/debug/stellar-contract-platform`; build it first with
`cargo build -p observatory-cli`. If the binary is absent the live tests are
skipped with an explanatory message.
