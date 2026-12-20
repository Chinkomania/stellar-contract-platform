"""Typed errors returned by the Observatory Python client."""

from __future__ import annotations

from typing import Optional

# Stable error codes published by GET /api/v1/errors. Unknown codes from newer
# servers are preserved verbatim on ApiError.code.
BAD_REQUEST = "bad_request"
UNAUTHORIZED = "unauthorized"
FORBIDDEN = "forbidden"
NOT_FOUND = "not_found"
METHOD_NOT_ALLOWED = "method_not_allowed"
UNSUPPORTED_MEDIA_TYPE = "unsupported_media_type"
NOT_ACCEPTABLE = "not_acceptable"
UNPROCESSABLE_ENTITY = "unprocessable_entity"
RATE_LIMITED = "rate_limited"
INTERNAL = "internal"
INVALID_INPUT = "invalid_input"
DECODE = "decode"
WASM = "wasm"
SPEC = "spec"
UNSUPPORTED = "unsupported"
RPC = "rpc"
VERIFICATION = "verification"
IO = "io"
CORS_ORIGIN_DENIED = "cors_origin_denied"
IDEMPOTENCY_CONFLICT = "idempotency_conflict"

KNOWN_ERROR_CODES = frozenset(
    {
        BAD_REQUEST,
        UNAUTHORIZED,
        FORBIDDEN,
        NOT_FOUND,
        METHOD_NOT_ALLOWED,
        UNSUPPORTED_MEDIA_TYPE,
        NOT_ACCEPTABLE,
        UNPROCESSABLE_ENTITY,
        RATE_LIMITED,
        INTERNAL,
        INVALID_INPUT,
        DECODE,
        WASM,
        SPEC,
        UNSUPPORTED,
        RPC,
        VERIFICATION,
        IO,
        CORS_ORIGIN_DENIED,
        IDEMPOTENCY_CONFLICT,
    }
)


class ObservatoryError(Exception):
    """Base class for every client failure."""


class ConfigError(ObservatoryError):
    """The client configuration is invalid."""


class ApiError(ObservatoryError):
    """The API returned a non-success status with a stable error code."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        rpc_kind: Optional[str] = None,
        rpc_code: Optional[int] = None,
        request_id: Optional[str] = None,
    ) -> None:
        super().__init__("API returned HTTP {0} ({1}): {2}".format(status, code, message))
        self.status = status
        self.code = code
        self.message = message
        self.rpc_kind = rpc_kind
        self.rpc_code = rpc_code
        self.request_id = request_id


class TimeoutError(ObservatoryError):  # noqa: A001 - mirrors the SDK error name
    """The request exceeded the configured timeout."""

    def __init__(self, timeout_seconds: float) -> None:
        super().__init__("request timed out after {0}s".format(timeout_seconds))
        self.timeout_seconds = timeout_seconds


class TransportError(ObservatoryError):
    """The transport failed before a complete response was received."""


class DecodeError(ObservatoryError):
    """The response was not the expected JSON shape."""


class ResponseTooLarge(ObservatoryError):
    """The response body exceeded the configured size limit."""
