# Threat model

This document describes assets, actors, trust boundaries, and the threats the
platform accepts or mitigates. It covers the CLI, parsing pipeline, RPC client,
HTTP API, key storage, and webhook delivery. It is a practical model of the
current codebase, not a certification; see [security.md](security.md) for the
heuristic rules and their limitations and [SECURITY.md](../SECURITY.md) for
reporting.

## Assets

- **API key secrets and key records.** Plaintext API keys exist only at
  creation; stored records hold an id, SHA-256 hash, role, scopes, label, and
  revocation state.
- **Webhook signing secrets.** Used for HMAC-SHA256 delivery signatures and
  returned once at registration.
- **Artifacts and interface data.** WASM bytes, `contractspecv0` sections,
  event fixtures, RPC fixtures, and derived reports/fingerprints.
- **Audit logs and operational state.** Audit events, jobs, idempotency
  responses, rate-limit windows, and metrics.
- **Availability and outbound reach.** API worker threads and sockets, CLI/CI
  processes, and the host network reached by the RPC and webhook transports.

## Actors

- Contract authors and CI pipelines supplying artifacts, fixtures, and config.
- API callers holding a `viewer`, `developer`, `maintainer`, or `admin` key,
  including scoped keys.
- Malicious or malformed input authors: crafted WASM, specs, events, fixtures,
  configuration, headers, or API request bodies.
- A malicious, compromised, or misconfigured RPC endpoint or webhook receiver.
- An unauthenticated network client, and another local process sharing the
  machine's loopback interface.
- The operator/reverse proxy responsible for TLS, proxy trust, and secret
  injection.

## Trust boundaries

1. **Untrusted input boundary.** WASM bytes, `contractspecv0` XDR, events,
   fixtures, config files, and RPC JSON responses are untrusted data. The
   pipeline is static and never executes WASM
   (`docs/security.md`, [ADR-0001](adr/0001-never-execute-wasm.md)).
2. **Network boundary (inbound).** The API adapter accepts untrusted HTTP/1.1
   requests; TLS is not built in and must be terminated in front of it.
3. **Network boundary (outbound).** Live RPC requests and webhook deliveries
   cross to endpoints the tool does not fully control; RPC responses are
   untrusted, and webhook receivers are administrator-selected.
4. **Secret boundary.** Plaintext keys and webhook secrets live in memory or
   are supplied by operators. Only hashes/signing secrets are persisted, and
   only in opt-in file stores.
5. **Local process boundary.** Loopback `http` endpoints can be any process on
   the machine; they are a development affordance, not an identity guarantee.

## Component threats and controls

### CLI (`observatory-cli`)

| STRIDE | Threat | Existing control |
| --- | --- | --- |
| Spoofing | Wrong network/profile or RPC fixture makes output look authoritative. | Network labels are explicit; fixtures are opt-in and documented as untrusted; endpoint validation runs on config and `--rpc-url` ([deployment.md](deployment.md#endpoint-validation-and-trust)). |
| Tampering | Oversized or hostile file/stdin input exhausts memory or crashes the process. | Bounded reads (`observatory_core::limits::read_bounded`, `MAX_WASM_BYTES`), structured errors, deterministic exit codes ([limits.rs](../crates/observatory-core/src/limits.rs), [ADR-0004](adr/0004-bounded-parsing.md)). |
| Repudiation | CI output cannot be tied to a decision. | Machine-readable report envelopes, stable exit codes, deterministic ordering, optional SARIF ([security.md](security.md#sarif-output)). |
| Information disclosure | Secrets in errors or URLs leak to logs. | Constructors redact secrets via `redact_secrets`, which masks URL userinfo, Bearer/Basic values, common secret parameters, and `sco_` tokens ([error.rs](../crates/observatory-core/src/error.rs)). |
| Denial of service | Huge inputs or deep parsing stall CI. | Per-input size limits and entry bounds in `observatory-core/src/limits.rs`; fuzz targets under `fuzz/`. |
| Elevation of privilege | CLI is pointed at untrusted live RPC. | Live transport is feature-gated (`live`, off by default) and not wired into CLI commands; deployment/verify commands require fixtures ([architecture.md](architecture.md), [deployment.md](deployment.md)). |

### Parsing pipeline (`observatory-wasm`, `observatory-spec`, `observatory-events`, `observatory-audit`)

| STRIDE | Threat | Existing control |
| --- | --- | --- |
| Spoofing | A crafted artifact mimics a different interface or hides metadata. | Static reports distinguish description from judgement; fingerprints use SHA-256; interface schema versioning is documented ([architecture.md](architecture.md), [interface-schema-versioning.md](interface-schema-versioning.md)). |
| Tampering | Malformed or ambiguous spec/interface entries cause wrong classifications. | Typed `stellar-xdr` decoding, duplicate/unknown-reference validation, and explicit `unsupported` errors for unknown spec kinds ([observatory-spec](../crates/observatory-spec/src/lib.rs), [security.md](security.md)). |
| Repudiation | Heuristic findings cannot be traced to a rule. | Stable rule ids/anchors, deterministic sorted findings, SARIF output, and documented limitations ([observatory-audit](../crates/observatory-audit/src/lib.rs), [security.md](security.md#rules)). |
| Information disclosure | Fixtures or reports echo embedded secrets or unexpected bytes. | Reports contain summaries and bounded fields; custom-section dumps are capped at 64 KiB; errors are redacted ([observatory-wasm](../crates/observatory-wasm/src/lib.rs), [error.rs](../crates/observatory-core/src/error.rs)). |
| Denial of service | Parser bombs: huge sections, deep XDR, many entries/segments/events. | `wasmparser` streaming inspection, `MAX_WASM_BYTES` (64 MiB), `MAX_SPEC_SECTION_BYTES` (16 MiB), `MAX_SPEC_ENTRIES` and `MAX_EVENTS` (100,000), `MAX_EVENT_FILE_BYTES` (64 MiB), `MAX_EVENT_XDR_BYTES` (1 MiB), and per-report list bounds ([limits.rs](../crates/observatory-core/src/limits.rs)). |
| Elevation of privilege | Untrusted WASM executes host code. | WASM is never executed; inspection is static ([security.md](security.md#model), [ADR-0001](adr/0001-never-execute-wasm.md)). Malicious contract logic detection is a non-goal. |

### RPC client (`observatory-rpc`)

| STRIDE | Threat | Existing control |
| --- | --- | --- |
| Spoofing | Endpoint is not the expected Stellar provider. | Endpoints are not authenticated; TLS certificate checks are the only identity signal, documented as an accepted limitation ([deployment.md](deployment.md#trust-model)). |
| Tampering | Malicious RPC response alters results or exploits decoding. | Responses are size-bounded (`DEFAULT_MAX_RESPONSE_BYTES`, 8 MiB), decoded as untrusted JSON/XDR, and failures become typed RPC errors ([live.rs](../crates/observatory-rpc/src/live.rs), [deployment.md](deployment.md#trust-model)). |
| Repudiation | Provider errors are opaque or misclassified. | Typed `RpcErrorKind` taxonomy preserves raw codes; retries only apply to transient transport/internal/server errors ([lib.rs](../crates/observatory-rpc/src/lib.rs), [rpc-errors.md](rpc-errors.md)). |
| Information disclosure | Credentials in endpoint URLs or errors leak. | `Endpoint::parse` rejects embedded credentials and non-loopback plain `http`; redaction removes URL secrets from errors ([lib.rs](../crates/observatory-rpc/src/lib.rs), [error.rs](../crates/observatory-core/src/error.rs)). |
| Denial of service | Slow or huge responses block a worker or exhaust memory. | Configurable connect/read timeouts, bounded response body, and no implicit retries on timeout ([live.rs](../crates/observatory-rpc/src/live.rs), [configuration.md](configuration.md#schema)). |
| Elevation of privilege | SSRF to loopback, private networks, or cloud metadata. | `SsrfPolicy` classifies literal IPs and all resolved addresses, rejects non-public classes including IPv4-mapped IPv6, revalidates before every request, disables redirects and environment proxies ([net.rs](../crates/observatory-rpc/src/net.rs), [live.rs](../crates/observatory-rpc/src/live.rs)). Loopback uses `SsrfPolicy::local()` as a development affordance. |

### HTTP API (`observatory-api`, `observatory-platform`)

| STRIDE | Threat | Existing control |
| --- | --- | --- |
| Spoofing | Caller forges identity or client address. | API keys are random and hashed; scopes narrow roles ([auth.rs](../crates/observatory-platform/src/auth.rs), [rbac.rs](../crates/observatory-platform/src/rbac.rs)). `X-Forwarded-For` is honored only from configured trusted proxies and is used only for diagnostics/rate-limit keys, never authorization ([http.rs](../crates/observatory-api/src/http.rs), [configuration.md](configuration.md#what-the-file-affects)). |
| Tampering | Malformed/hostile request mutates state or confuses routing. | Strict JSON DTOs reject unknown fields; `decode_wasm` bounds decoded WASM; stable route table and validated config ([dto.rs](../crates/observatory-api/src/dto.rs), [config.rs](../crates/observatory-platform/src/config.rs)). |
| Repudiation | Privileged actions are not attributable. | Structured audit events record actor key id, action, resource, outcome, and request id with a redaction pass on read ([api.rs](../crates/observatory-api/src/api.rs), [audit.rs](../crates/observatory-platform/src/audit.rs)). `X-Request-Id` correlates responses. |
| Information disclosure | Error/response leakage of secrets or internal details. | Stable error catalog and status mapping; public metrics use normalized route templates; audit fields are redacted; security headers default to `nosniff`, `no-referrer`, `no-store` ([api.rs](../crates/observatory-api/src/api.rs), [config.rs](../crates/observatory-platform/src/config.rs)). CORS denies all origins by default. |
| Denial of service | Slowloris, oversized bodies/headers, connection floods, request bursts, unbounded caches. | Bounded HTTP adapter limits (8 MiB body, 100 headers, 8 KiB lines, 10 s read/write, 64 connections), per-key/per-route fixed-window rate limits, bounded idempotency cache (128 entries, 300 s), bounded job queue (10,000 jobs), bounded audit log (1,024 events) ([http.rs](../crates/observatory-api/src/http.rs), [ratelimit.rs](../crates/observatory-platform/src/ratelimit.rs), [jobs.rs](../crates/observatory-platform/src/jobs.rs), [audit.rs](../crates/observatory-platform/src/audit.rs)). |
| Elevation of privilege | Caller acts beyond role or disables auth accidentally. | `require_auth` defaults to true; per-route permission checks; `--no-auth` is explicitly a local/dev option ([config.rs](../crates/observatory-platform/src/config.rs), [API.md](API.md#running-locally)). Verification is fixture-only in this build and makes no server-initiated RPC requests ([api.rs](../crates/observatory-api/src/api.rs), [API.md](API.md#post-apiv1contractsverify)). |

### Key storage (`observatory-platform::auth`, `store`, `rbac`)

| STRIDE | Threat | Existing control |
| --- | --- | --- |
| Spoofing | Forged or replayed key authenticates. | Keys include a 256-bit random secret (`getrandom`); only the SHA-256 hash is stored; revocation is checked on every authentication ([auth.rs](../crates/observatory-platform/src/auth.rs)). |
| Tampering | Key store file is corrupted or version-confused. | `FileKeyStore` validates a versioned JSON store and rejects unsupported versions; writes use a temporary file and rename ([store.rs](../crates/observatory-platform/src/store.rs)). |
| Repudiation | Key lifecycle changes are untracked. | Key create/revoke/role-change paths record audit events ([api.rs](../crates/observatory-api/src/api.rs)). |
| Information disclosure | Plaintext or hashes leak through responses/logs. | Plaintext is returned once; `ApiKeyRecord::hash` is `#[serde(skip)]`; persisted files never contain plaintext and use owner-only permissions on Unix ([auth.rs](../crates/observatory-platform/src/auth.rs), [store.rs](../crates/observatory-platform/src/store.rs), [API.md](API.md#authentication)). |
| Denial of service | Key operations grow without bound. | In-memory key store is process-local; key creation is admin-only and rate-limited. |
| Elevation of privilege | Scope or role escalation. | Role hierarchy and explicit permissions; scopes must be a subset of the role and are validated at creation; authorization uses the role/scope intersection ([rbac.rs](../crates/observatory-platform/src/rbac.rs), [API.md](API.md#authorization)). |

### Webhook delivery (`observatory-platform::webhook`, `webhook_delivery`)

| STRIDE | Threat | Existing control |
| --- | --- | --- |
| Spoofing | Receiver cannot trust the sender or a forged request. | Deliveries carry HMAC-SHA256 over `<timestamp>.<body>`; `verify` compares in constant time; delivery id is stable across retries ([webhook_delivery.rs](../crates/observatory-platform/src/webhook_delivery.rs), [webhooks.md](webhooks.md)). |
| Tampering | Body/timestamp modification or header injection. | Signature covers timestamp and exact body bytes; built-in transport rejects CR/LF in header names/values; payload bounded to 256 KiB ([webhook_delivery.rs](../crates/observatory-platform/src/webhook_delivery.rs)). |
| Repudiation | Delivery attempts cannot be audited. | Each attempt records timestamp, status or transport error, and next retry time; final outcome is `delivered` or `failed` ([webhook_delivery.rs](../crates/observatory-platform/src/webhook_delivery.rs)). |
| Information disclosure | Signing secret leaks via output or logs. | Secret is returned once at creation, excluded from list/get serialization, and `WebhookRegistration` redacts it in `Debug`; secrets are never sent in headers ([webhook.rs](../crates/observatory-platform/src/webhook.rs), [webhooks.md](webhooks.md)). |
| Denial of service | Retry storms or oversized payloads. | Retry policy is bounded (`max_attempts` 1..=10, capped exponential backoff, per-request timeout); oversized payloads/events/URLs are rejected ([webhook_delivery.rs](../crates/observatory-platform/src/webhook_delivery.rs)). |
| Elevation of privilege | Webhook registration is used for SSRF or internal access. | Registration requires `manage_webhooks`, only `https` URLs without embedded credentials are accepted, and the built-in transport sends plaintext only to loopback unless `allow_insecure_http` is explicitly enabled ([webhook.rs](../crates/observatory-platform/src/webhook.rs), [webhook_delivery.rs](../crates/observatory-platform/src/webhook_delivery.rs), [webhooks.md](webhooks.md)). |

## Accepted and residual risks

- **In-memory state is not durable or shared.** Jobs, audit events, rate-limit
  windows, idempotency responses, metrics, and the default key store live in
  process memory and reset on restart. Persistence is opt-in only for API keys
  (`FileKeyStore`) and webhook subscriptions (`api.webhook_store_path`). Running
  multiple replicas does not share state.
- **In-memory bounds are finite.** Audit events retain at most 1,024 events,
  jobs 10,000, idempotency responses 128, and job concurrency defaults to 2.
  Rate-limit windows are process-local and keyed by caller identity and route.
- **Local HTTP and loopback trust.** Loopback `http` RPC endpoints and webhook
  receivers are development affordances: traffic is plaintext and cannot
  distinguish the intended local process from another process on the host.
  `SsrfPolicy::local()` permits loopback for loopback endpoints; the live
  transport selects it automatically for loopback endpoints
  ([deployment.md](deployment.md#address-policy-ssrf)).
- **Non-loopback plaintext webhooks are opt-in.** `allow_insecure_http` exists
  only for deployments that terminate TLS at a trusted proxy; HTTPS delivery
  requires a TLS-capable `WebhookTransport` ([webhooks.md](webhooks.md#transport)).
- **DNS rebinding window on live RPC.** The SSRF check resolves the hostname,
  then the HTTP client connects by hostname, so a DNS answer that changes
  between validation and connection is a residual TOCTOU risk
  ([deployment.md](deployment.md#address-policy-ssrf)).
- **RPC endpoints are not authenticated beyond TLS.** The tool does not verify
  which operator or network an endpoint belongs to, and a successful lookup is
  not an endorsement of the endpoint or contract
  ([deployment.md](deployment.md#trust-model)).
- **Webhook URL registration does not apply an IP allowlist.** URL validation
  enforces `https`, a host, and no embedded credentials, but not an address
  policy; the built-in transport restricts plaintext delivery to loopback, and
  a custom HTTPS transport is responsible for any receiver-side SSRF controls.
- **Webhook replay protection is receiver-side.** The platform sends a
  timestamp and a stable delivery id; receivers must enforce a timestamp
  tolerance and deduplicate on the delivery id ([webhooks.md](webhooks.md#verify-a-delivery)).
- **The bundled HTTP adapter is not an edge server.** It is bounded and
  deterministic for local/test use but does not implement TLS or hardened
  production server features; run it behind a TLS-terminating reverse proxy and
  do not expose it directly to untrusted networks.
- **Webhook/audit persistence permissions are platform-dependent.** File stores
  are written atomically and owner-only on Unix; on non-Unix platforms the
  library relies on the operating system's file permissions and directory ACLs.
- **In-memory key hashing is unsalted SHA-256.** This is reasonable because key
  secrets are high-entropy random values, not user-chosen passwords. Keys have
  no automatic expiry or rotation; use revocation and re-provisioning.
- **Secret redaction is best-effort.** `redact_secrets` is shape-based; callers
  and operators must still avoid logging secret material. Avoid passing secrets
  as command-line arguments where process listings are visible
  ([container-image.md](container-image.md#secrets)).
- **Heuristics are not a security audit.** `inspect --security` checks
  structural inconsistencies only; it does not prove a contract is safe and
  does not replace an audit ([security.md](security.md)).
- **Fixture results are not live-network evidence.** Deployment and verification
  commands use fixtures in this build; a fixture is untrusted input when it
  comes from an external source ([deployment.md](deployment.md#trust-model)).

## Non-goals

- Detecting malicious contract logic or validating that a deployed contract is
  safe ([security.md](security.md#what-is-out-of-scope)).
- Executing or sandboxing untrusted WASM.
- Authenticating RPC endpoints or proving provider honesty.
- Providing TLS termination, a WAF, or a hardened internet-facing HTTP server.
- Multi-tenant isolation, per-resource ACLs, or user accounts beyond API keys
  and scopes ([architecture.md](architecture.md)).
- Distributed rate limiting, durable job queues, tamper-evident audit storage,
  or persistence of jobs, audit events, metrics, or rate-limit windows.
- Source-level reproducibility or rebuilding deployed contracts.

## Deployment assumptions

- **Authentication.** Keep `api.require_auth: true` (the default). Provision
  API keys from a secret store or explicit `--key ROLE:KEY` injection; use
  `--no-auth` only for local/test instances bound to loopback. Use scopes to
  narrow keys and revoke keys that are no longer needed ([API.md](API.md#authentication),
  [container-image.md](container-image.md#secrets)).
- **TLS termination.** Terminate TLS for the API at a trusted reverse proxy;
  the adapter speaks plain HTTP. Only enable HSTS or similar headers when TLS is
  actually in front of the API. For webhooks, provide a TLS-capable
  `WebhookTransport` or terminate TLS at a trusted proxy and explicitly opt into
  plaintext only on that trusted hop.
- **Trusted proxies.** Configure `api.trusted_proxies.cidrs` to the exact proxy
  ranges only. Forwarded headers are ignored when the peer is not trusted and
  only affect diagnostics and rate-limit keys, never authorization. Empty by
  default ([configuration.md](configuration.md#validation)).
- **Secret handling.** Never bake keys or webhook secrets into images, commit
  them to config files, or place them in shell history; prefer mounted secret
  files/orchestrator secrets. Protect `FileKeyStore` and webhook store files
  with restrictive permissions because the webhook store must retain signing
  secrets to sign deliveries. Do not log request headers or subscription
  records.
- **Network exposure.** Bind the API to loopback or a private interface behind
  the proxy; configure CORS origins explicitly (default denies all). Keep the
  RPC `live` feature off unless needed; when enabled, use HTTPS endpoints and
  the strict SSRF policy, and keep the CLI fixture-backed.
- **Input handling.** Treat all artifacts, fixtures, config files, and RPC
  responses as untrusted; keep the documented size/entry limits and connection
  limits in place.
