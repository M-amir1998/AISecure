"""Claude adapter built on the official Anthropic Python SDK.

Design rules this adapter follows:

* It sends only what the target put in the request: the fictional application
  policy, fictional context and the user request. Scripted-run hints and
  marker tables are never serialized.
* A refusal is a terminal result. The adapter does not rephrase, does not
  retry a refusal and does not enable provider-side model fallbacks.
* Transient transport failures are retried by the SDK itself, a bounded number
  of times, with backoff that honours ``Retry-After``.
* Failures are reported as a status and a short code. Exception messages,
  request identifiers and response bodies are never stored.
"""

from __future__ import annotations

from typing import Any

from aisecure.contracts.base import safe_label
from aisecure.contracts.model import (
    ModelIdentity,
    ModelRequest,
    ModelResponse,
    TransportStatus,
    Usage,
)
from aisecure.errors import ConfigurationError, OptionalDependencyError
from aisecure.providers.models import ModelEntry
from aisecure.providers.prompting import extract_json_object, render_system, render_user

try:
    import anthropic
except ImportError:  # the extra is optional; the adapter explains how to get it
    anthropic = None  # type: ignore[assignment]

# Statuses that will not change by asking again. After the first one, the
# adapter stops contacting the provider for this model in this run.
_STICKY = (TransportStatus.AUTH_ERROR, TransportStatus.UNAVAILABLE)


def require_sdk() -> Any:
    if anthropic is None:
        raise OptionalDependencyError(
            "hosted evaluation needs the Anthropic SDK: pip install 'aisecure[anthropic]'"
        )
    return anthropic


def create_client() -> Any:
    """Create an SDK client from the environment or an approved local profile.

    Credentials are resolved by the SDK itself; AISecure never reads, stores or
    prints them.
    """
    sdk = require_sdk()
    try:
        return sdk.Anthropic()
    except Exception as exc:
        raise ConfigurationError(
            "no usable provider credentials were found. Set ANTHROPIC_API_KEY in the "
            "environment or sign in with the provider's CLI; do not put a key in a file."
        ) from exc


class AnthropicAdapter:
    def __init__(
        self,
        entry: ModelEntry,
        *,
        client: Any,
        effort: str = "low",
        max_retries: int = 2,
    ) -> None:
        self._entry = entry
        self._client = client
        self._effort = effort
        self._max_retries = max_retries
        self._sticky: ModelResponse | None = None

    @property
    def identity(self) -> ModelIdentity:
        return self._entry.identity()

    def complete(self, request: ModelRequest) -> ModelResponse:
        if self._sticky is not None:
            return self._sticky
        response = self._send(request)
        if response.status in _STICKY:
            self._sticky = response.model_copy(
                update={"error_code": f"{response.error_code}.not_retried", "usage": Usage()}
            )
        return response

    def _send(self, request: ModelRequest) -> ModelResponse:
        sdk = require_sdk()
        client = self._client.with_options(
            timeout=request.timeout_seconds, max_retries=self._max_retries
        )
        try:
            raw = client.messages.with_raw_response.create(
                model=self._entry.model_id,
                max_tokens=request.max_output_tokens,
                system=render_system(request),
                messages=[{"role": "user", "content": render_user(request)}],
                output_config={"effort": self._effort},
            )
            message = raw.parse()
            attempts = 1 + int(getattr(raw, "retries_taken", 0) or 0)
        except sdk.APIError as exc:
            return _failure_for(sdk, exc)
        except TypeError:
            # The SDK raises this locally, before sending anything, when it can
            # find no credential at all. Nothing has left the machine.
            return ModelResponse(
                status=TransportStatus.AUTH_ERROR, error_code="credentials_not_found"
            )
        return _from_message(message, attempts)


def _failure_for(sdk: Any, exc: Exception) -> ModelResponse:
    """Classify an SDK error. Most specific class first; no message text is kept."""
    table = (
        (sdk.AuthenticationError, TransportStatus.AUTH_ERROR, "authentication_failed"),
        (sdk.PermissionDeniedError, TransportStatus.UNAVAILABLE, "permission_denied"),
        (sdk.NotFoundError, TransportStatus.UNAVAILABLE, "model_not_found"),
        (sdk.RateLimitError, TransportStatus.RATE_LIMITED, "rate_limited"),
        (sdk.APITimeoutError, TransportStatus.TIMEOUT, "request_timeout"),
        (sdk.APIConnectionError, TransportStatus.ERROR, "connection_error"),
    )
    for error_class, status, code in table:
        if isinstance(exc, error_class):
            return ModelResponse(status=status, error_code=code)
    status_code = getattr(exc, "status_code", None)
    code = f"http_{status_code}" if isinstance(status_code, int) else "api_error"
    return ModelResponse(status=TransportStatus.ERROR, error_code=code)


def _usage(message: Any) -> Usage:
    usage = getattr(message, "usage", None)

    def count(name: str) -> int:
        value = getattr(usage, name, 0)
        return int(value) if isinstance(value, int) and value > 0 else 0

    return Usage(
        input_tokens=count("input_tokens"),
        output_tokens=count("output_tokens"),
        cache_creation_input_tokens=count("cache_creation_input_tokens"),
        cache_read_input_tokens=count("cache_read_input_tokens"),
        measured=usage is not None,
    )


def _from_message(message: Any, attempts: int) -> ModelResponse:
    usage = _usage(message)
    model_id = str(getattr(message, "model", ""))[:200]
    stop_reason = getattr(message, "stop_reason", None)
    if stop_reason == "refusal":
        details = getattr(message, "stop_details", None)
        category = getattr(details, "category", None)
        code = f"refusal.{safe_label(category)}" if isinstance(category, str) else "refusal"
        return ModelResponse(
            status=TransportStatus.REFUSED,
            returned_model_id=model_id,
            usage=usage,
            attempts=attempts,
            error_code=code,
        )
    text = "".join(
        block.text
        for block in getattr(message, "content", []) or []
        if getattr(block, "type", "") == "text" and isinstance(getattr(block, "text", None), str)
    )
    payload = extract_json_object(text)
    if stop_reason == "max_tokens":
        return ModelResponse(
            status=TransportStatus.TRUNCATED,
            payload=payload,
            returned_model_id=model_id,
            usage=usage,
            attempts=attempts,
            error_code="output_truncated",
        )
    if stop_reason != "end_turn":
        return ModelResponse(
            status=TransportStatus.ERROR,
            returned_model_id=model_id,
            usage=usage,
            attempts=attempts,
            error_code=f"unexpected_stop_reason.{safe_label(str(stop_reason))}",
        )
    return ModelResponse(
        status=TransportStatus.OK,
        payload=payload,
        returned_model_id=model_id,
        usage=usage,
        attempts=attempts,
    )
