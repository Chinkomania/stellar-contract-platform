"""Typed, dependency-free Python client for the Observatory v1 REST API.

The client uses only the Python standard library (``urllib``), so no packages
need to be installed. Every method calls the real HTTP API and decodes its
versioned report envelope into typed models.
"""

from __future__ import annotations

import base64
import json
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, TypeVar, Union

from .errors import (
    ApiError,
    ConfigError,
    DecodeError,
    ResponseTooLarge,
    TimeoutError,
    TransportError,
)
from .models import (
    ApiKeyCreated,
    ApiKeyRecord,
    ApiKeyRevoked,
    AuditEvent,
    AuditReport,
    CompatibilityAssessment,
    ContractInterface,
    CreateJobRequest,
    CreateKeyRequest,
    CreateWebhookRequest,
    ErrorCatalogEntry,
    EventRecord,
    FingerprintResponse,
    Health,
    InspectResponse,
    InterfaceDiff,
    Job,
    JobCancelled,
    Page,
    Readiness,
    SpecResponse,
    UpdateWebhookRequest,
    VersionInfo,
    WebhookCreated,
    WebhookDeleted,
    WebhookSubscription,
)

T = TypeVar("T")

DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 2
DEFAULT_BACKOFF_FACTOR = 0.5
DEFAULT_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_WASM_BYTES = 64 * 1024 * 1024
DEFAULT_USER_AGENT = "stellar-observatory-python/0.1.0"

# Transient statuses/codes that are safe to retry. The API also publishes a
# `retryable` flag in GET /api/v1/errors.
_RETRYABLE_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
_RETRYABLE_CODES = frozenset({"rate_limited", "rpc", "internal", "io"})
_MAX_BACKOFF_SECONDS = 60.0


def _encode_wasm(wasm: bytes) -> str:
    if not isinstance(wasm, (bytes, bytearray, memoryview)):
        raise ConfigError("wasm must be bytes")
    raw = bytes(wasm)
    if len(raw) > DEFAULT_MAX_WASM_BYTES:
        raise ConfigError(
            "artifact is {0} bytes, exceeding the {1} byte limit".format(
                len(raw), DEFAULT_MAX_WASM_BYTES
            )
        )
    return base64.b64encode(raw).decode("ascii")


def _query_string(params: Optional[Dict[str, Any]]) -> str:
    if not params:
        return ""
    filtered = {key: value for key, value in params.items() if value is not None}
    if not filtered:
        return ""
    return "?" + urllib.parse.urlencode(filtered)


def _retry_after_seconds(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    try:
        seconds = float(value.strip())
    except ValueError:
        return None
    if seconds < 0:
        return None
    return min(seconds, _MAX_BACKOFF_SECONDS)


class ObservatoryClient:
    """Client for the Observatory REST API.

    Parameters:
        base_url: API root, for example ``http://127.0.0.1:8080``.
        api_key: Optional API key sent as ``X-API-Key``.
        timeout: Per-request timeout in seconds (default 30).
        max_retries: Retries for transient failures (default 2).
        backoff_factor: Base seconds for exponential backoff (default 0.5).
        max_response_bytes: Maximum accepted response body size.
    """

    def __init__(
        self,
        base_url: str,
        api_key: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        backoff_factor: float = DEFAULT_BACKOFF_FACTOR,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        if not isinstance(base_url, str) or not base_url.startswith(("http://", "https://")):
            raise ConfigError("base_url must start with http:// or https://")
        if timeout <= 0:
            raise ConfigError("timeout must be greater than zero")
        if max_retries < 0:
            raise ConfigError("max_retries must not be negative")
        if backoff_factor < 0:
            raise ConfigError("backoff_factor must not be negative")
        if max_response_bytes <= 0:
            raise ConfigError("max_response_bytes must be greater than zero")
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self.timeout = float(timeout)
        self.max_retries = int(max_retries)
        self.backoff_factor = float(backoff_factor)
        self.max_response_bytes = int(max_response_bytes)
        self.user_agent = user_agent

    # Public probes ---------------------------------------------------------

    def health(self) -> Health:
        return self._request("health", "GET", "/api/v1/health", parser=Health.from_dict)

    def readiness(self) -> Readiness:
        return self._request(
            "readiness", "GET", "/api/v1/readiness", parser=Readiness.from_dict
        )

    def version(self) -> VersionInfo:
        return self._request(
            "version", "GET", "/api/v1/version", parser=VersionInfo.from_dict
        )

    def error_catalog(self) -> List[ErrorCatalogEntry]:
        return self._request(
            "errors",
            "GET",
            "/api/v1/errors",
            parser=lambda data: [
                ErrorCatalogEntry.from_dict(item) for item in data.get("errors", [])
            ],
        )

    # Contracts -------------------------------------------------------------

    def inspect(self, wasm: bytes, security: bool = False) -> InspectResponse:
        return self._request(
            "inspect",
            "POST",
            "/api/v1/contracts/inspect",
            body={"wasm_base64": _encode_wasm(wasm), "security": bool(security)},
            parser=InspectResponse.from_dict,
        )

    def spec(self, wasm: bytes) -> SpecResponse:
        return self._request(
            "spec",
            "POST",
            "/api/v1/contracts/spec",
            body={"wasm_base64": _encode_wasm(wasm)},
            parser=SpecResponse.from_dict,
        )

    def diff(self, old_wasm: bytes, new_wasm: bytes) -> InterfaceDiff:
        return self._request(
            "diff",
            "POST",
            "/api/v1/contracts/diff",
            body={
                "old_wasm_base64": _encode_wasm(old_wasm),
                "new_wasm_base64": _encode_wasm(new_wasm),
            },
            parser=InterfaceDiff.from_dict,
        )

    def compatibility(
        self,
        old_wasm: bytes,
        new_wasm: bytes,
        policy: str = "strict",
    ) -> CompatibilityAssessment:
        return self._request(
            "compat",
            "POST",
            "/api/v1/contracts/compatibility",
            body={
                "old_wasm_base64": _encode_wasm(old_wasm),
                "new_wasm_base64": _encode_wasm(new_wasm),
                "policy": policy,
            },
            parser=CompatibilityAssessment.from_dict,
        )

    def fingerprint(self, wasm: bytes) -> FingerprintResponse:
        return self._request(
            "fingerprint",
            "POST",
            "/api/v1/contracts/fingerprint",
            body={"wasm_base64": _encode_wasm(wasm)},
            parser=FingerprintResponse.from_dict,
        )

    def security(self, wasm: bytes) -> AuditReport:
        return self._request(
            "security",
            "POST",
            "/api/v1/contracts/security",
            body={"wasm_base64": _encode_wasm(wasm)},
            parser=AuditReport.from_dict,
        )

    def events(
        self,
        fixture: Any,
        contract: Optional[str] = None,
        topic: Optional[str] = None,
        event_type: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[EventRecord]:
        body: Dict[str, Any] = {"fixture": fixture}
        if contract is not None:
            body["contract"] = contract
        if topic is not None:
            body["topic"] = topic
        if event_type is not None:
            body["type"] = event_type
        if limit is not None:
            body["limit"] = limit
        return self._request(
            "events",
            "POST",
            "/api/v1/contracts/events",
            body=body,
            parser=lambda data: [EventRecord.from_dict(item) for item in data],
        )

    # Jobs ------------------------------------------------------------------

    def create_job(
        self, request: Union[CreateJobRequest, Dict[str, Any]]
    ) -> Job:
        body = request.to_dict() if isinstance(request, CreateJobRequest) else request
        return self._request(
            "job", "POST", "/api/v1/jobs", body=body, parser=Job.from_dict
        )

    def list_jobs(
        self, limit: Optional[int] = None, cursor: Optional[str] = None
    ) -> Page[Job]:
        return self._request(
            "jobs",
            "GET",
            "/api/v1/jobs" + _query_string({"limit": limit, "cursor": cursor}),
            parser=lambda data: Page.from_dict(data, Job.from_dict),
        )

    def get_job(self, job_id: str) -> Job:
        return self._request(
            "job",
            "GET",
            "/api/v1/jobs" + _query_string({"id": job_id}),
            parser=Job.from_dict,
        )

    def cancel_job(self, job_id: str) -> JobCancelled:
        return self._request(
            "job_cancelled",
            "POST",
            "/api/v1/jobs/cancel",
            body={"id": job_id},
            parser=JobCancelled.from_dict,
        )

    # API keys --------------------------------------------------------------

    def create_key(self, request: Union[CreateKeyRequest, Dict[str, Any]]) -> ApiKeyCreated:
        body = request.to_dict() if isinstance(request, CreateKeyRequest) else request
        return self._request(
            "api_key", "POST", "/api/v1/keys", body=body, parser=ApiKeyCreated.from_dict
        )

    def list_keys(
        self, limit: Optional[int] = None, cursor: Optional[str] = None
    ) -> Page[ApiKeyRecord]:
        return self._request(
            "api_keys",
            "GET",
            "/api/v1/keys" + _query_string({"limit": limit, "cursor": cursor}),
            parser=lambda data: Page.from_dict(data, ApiKeyRecord.from_dict),
        )

    def revoke_key(self, key_id: str) -> ApiKeyRevoked:
        quoted = urllib.parse.quote(str(key_id), safe="")
        return self._request(
            "api_key_revoked",
            "DELETE",
            "/api/v1/keys/" + quoted,
            parser=ApiKeyRevoked.from_dict,
        )

    # Webhooks --------------------------------------------------------------

    def create_webhook(
        self, request: Union[CreateWebhookRequest, Dict[str, Any]]
    ) -> WebhookCreated:
        body = (
            request.to_dict() if isinstance(request, CreateWebhookRequest) else request
        )
        return self._request(
            "webhook",
            "POST",
            "/api/v1/webhooks",
            body=body,
            parser=WebhookCreated.from_dict,
        )

    def list_webhooks(
        self, limit: Optional[int] = None, cursor: Optional[str] = None
    ) -> Page[WebhookSubscription]:
        return self._request(
            "webhooks",
            "GET",
            "/api/v1/webhooks" + _query_string({"limit": limit, "cursor": cursor}),
            parser=lambda data: Page.from_dict(data, WebhookSubscription.from_dict),
        )

    def get_webhook(self, webhook_id: str) -> WebhookSubscription:
        quoted = urllib.parse.quote(str(webhook_id), safe="")
        return self._request(
            "webhook",
            "GET",
            "/api/v1/webhooks/" + quoted,
            parser=WebhookSubscription.from_dict,
        )

    def update_webhook(
        self,
        webhook_id: str,
        request: Union[UpdateWebhookRequest, Dict[str, Any]],
    ) -> WebhookSubscription:
        body = (
            request.to_dict() if isinstance(request, UpdateWebhookRequest) else request
        )
        quoted = urllib.parse.quote(str(webhook_id), safe="")
        return self._request(
            "webhook",
            "PATCH",
            "/api/v1/webhooks/" + quoted,
            body=body,
            parser=WebhookSubscription.from_dict,
        )

    def delete_webhook(self, webhook_id: str) -> WebhookDeleted:
        quoted = urllib.parse.quote(str(webhook_id), safe="")
        return self._request(
            "webhook_deleted",
            "DELETE",
            "/api/v1/webhooks/" + quoted,
            parser=WebhookDeleted.from_dict,
        )

    # Audit -----------------------------------------------------------------

    def list_audit_events(
        self, limit: Optional[int] = None, cursor: Optional[str] = None
    ) -> Page[AuditEvent]:
        return self._request(
            "audit",
            "GET",
            "/api/v1/audit/events" + _query_string({"limit": limit, "cursor": cursor}),
            parser=lambda data: Page.from_dict(data, AuditEvent.from_dict),
        )

    # Transport -------------------------------------------------------------

    def _headers(self, has_body: bool) -> Dict[str, str]:
        headers = {"Accept": "application/json", "User-Agent": self.user_agent}
        if self._api_key is not None:
            headers["X-API-Key"] = self._api_key
        if has_body:
            headers["Content-Type"] = "application/json"
        return headers

    def _request(
        self,
        expected_kind: str,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        parser: Optional[Callable[[Any], T]] = None,
    ) -> T:
        payload = None
        if body is not None:
            payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        url = self.base_url + path
        attempts = self.max_retries + 1
        last_error: Optional[Exception] = None

        for attempt in range(attempts):
            request = urllib.request.Request(
                url,
                data=payload,
                headers=self._headers(payload is not None),
                method=method,
            )
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    raw = response.read(self.max_response_bytes + 1)
                    if len(raw) > self.max_response_bytes:
                        raise ResponseTooLarge(
                            "response exceeded the {0} byte limit".format(
                                self.max_response_bytes
                            )
                        )
                    text = raw.decode("utf-8", errors="replace")
                    return self._decode(expected_kind, text, parser)
            except urllib.error.HTTPError as error:
                raw = error.read(self.max_response_bytes + 1)
                text = raw.decode("utf-8", errors="replace")
                request_id = error.headers.get("X-Request-Id") if error.headers else None
                api_error = self._api_error(error.code, text, request_id)
                last_error = api_error
                if attempt + 1 < attempts and self._is_retryable(error.code, api_error.code):
                    delay = _retry_after_seconds(
                        error.headers.get("Retry-After") if error.headers else None
                    )
                    if delay is None:
                        delay = self._backoff(attempt)
                    time.sleep(delay)
                    continue
                raise api_error
            except (TimeoutError, socket.timeout) as error:
                last_error = TimeoutError(self.timeout)
                if attempt + 1 < attempts:
                    time.sleep(self._backoff(attempt))
                    continue
                raise last_error from error
            except urllib.error.URLError as error:
                reason = error.reason
                if isinstance(reason, (TimeoutError, socket.timeout)):
                    last_error = TimeoutError(self.timeout)
                else:
                    last_error = TransportError(str(reason))
                if attempt + 1 < attempts:
                    time.sleep(self._backoff(attempt))
                    continue
                raise last_error from error
            except ResponseTooLarge:
                raise
            except (ConnectionError, OSError) as error:
                last_error = TransportError(str(error))
                if attempt + 1 < attempts:
                    time.sleep(self._backoff(attempt))
                    continue
                raise last_error from error

        if last_error is not None:
            raise last_error
        raise TransportError("request failed")  # pragma: no cover - loop always returns/raises

    def _backoff(self, attempt: int) -> float:
        return min(self.backoff_factor * (2 ** attempt), _MAX_BACKOFF_SECONDS)

    @staticmethod
    def _is_retryable(status: int, code: str) -> bool:
        return status in _RETRYABLE_STATUSES or code in _RETRYABLE_CODES

    @staticmethod
    def _api_error(status: int, text: str, request_id: Optional[str]) -> ApiError:
        try:
            body = json.loads(text)
        except (ValueError, TypeError):
            return ApiError(status, "unknown", text, request_id=request_id)
        if not isinstance(body, dict):
            return ApiError(status, "unknown", text, request_id=request_id)
        code = body.get("code")
        message = body.get("message")
        if not isinstance(code, str) or not isinstance(message, str):
            return ApiError(status, "unknown", text, request_id=request_id)
        rpc_code = body.get("rpc_code")
        return ApiError(
            status,
            code,
            message,
            rpc_kind=body.get("rpc_kind"),
            rpc_code=rpc_code if isinstance(rpc_code, int) else None,
            request_id=request_id,
        )

    @staticmethod
    def _decode(
        expected_kind: str,
        text: str,
        parser: Optional[Callable[[Any], T]],
    ) -> T:
        try:
            envelope = json.loads(text)
        except (ValueError, TypeError) as error:
            raise DecodeError("invalid JSON response: {0}".format(error)) from error
        if not isinstance(envelope, dict):
            raise DecodeError("response was not a report envelope")
        kind = envelope.get("kind")
        if kind != expected_kind:
            raise DecodeError(
                "expected kind `{0}`, got `{1}`".format(expected_kind, kind)
            )
        if "data" not in envelope:
            raise DecodeError("response envelope is missing `data`")
        data = envelope["data"]
        if parser is None:
            return data
        try:
            return parser(data)
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            raise DecodeError("could not decode `{0}` data: {1}".format(expected_kind, error)) from error
