"""Verify AWS Lambda proxy events from API Gateway."""

from typing import Mapping

from .core import WebhookVerifier
from .encoding import decode_base64
from .errors import HookVerifyError, VerificationResult


def verify_event(verifier: WebhookVerifier, event: Mapping[str, object]) -> VerificationResult:
    """Verify an API Gateway event without parsing or re-serializing its body."""
    if not isinstance(event, Mapping):
        raise HookVerifyError("invalid_body", "expected an API Gateway event mapping")
    body = event.get("body")
    encoded = event.get("isBase64Encoded", False)
    if not isinstance(body, str) or not isinstance(encoded, bool):
        raise HookVerifyError("invalid_body", "expected a string body and a boolean base64 flag")
    try:
        raw = decode_base64(body, "body") if encoded and body else body.encode("utf-8")
    except (HookVerifyError, UnicodeEncodeError) as exc:
        raise HookVerifyError("invalid_body", "invalid API Gateway body encoding") from exc

    headers = event.get("headers")
    multi = event.get("multiValueHeaders")
    if headers is None:
        headers = {}
    if not isinstance(headers, Mapping) or (multi is not None and not isinstance(multi, Mapping)):
        raise HookVerifyError("invalid_headers", "expected API Gateway header mappings")
    if multi:
        # REST API events can include the same header in both representations.
        # Keep all its values without counting the single-value copy twice.
        names = {name.lower() for name in multi if isinstance(name, str)}
        headers = {name: value for name, value in headers.items()
                   if isinstance(name, str) and name.lower() not in names}
        headers.update(multi)
    return verifier.verify(headers, raw)
