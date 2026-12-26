"""Core verifier: provider dispatch, constant-time HMAC check, and replay defense."""

import hmac
import hashlib
from typing import Callable, Optional, Sequence, Union

from .encoding import ct_equal, current_time, is_blank
from .errors import HookVerifyError, Headers, ReplayStore, VerificationResult
from .providers import _prepared_secret, get_provider
from .replay import MemoryReplayStore

MAX_CANDIDATE_SIGNATURES = 32

__all__ = ["WebhookVerifier"]


class WebhookVerifier:
    """Verify webhook signatures over an exact raw request body.

    Args:
        secrets: Rotation list of shared secrets. Each is tried in order.
        provider: Registered provider name (github, stripe, slack, shopify,
            linear, svix, or a custom provider) or alias such as
            ``standard-webhooks``. Aliases resolve to the canonical provider.
        replay_store: Store that enforces one-time consumption. Defaults to a
            bounded in-memory store that remembers a delivery for at least
            10 minutes and for as long as its timestamp is accepted.
        tolerance_seconds: Maximum accepted past/future timestamp skew.
        clock: Zero-argument callable returning POSIX seconds.
        max_candidate_signatures: Hard cap on signature values per request.
        endpoint_id: Stable logical endpoint identity used in the replay key. Required
            whenever one replay store is shared by multiple logical endpoints.
        replay_namespace: Deprecated alias for endpoint_id.
    """

    def __init__(
        self,
        secrets: Sequence[str],
        provider: str,
        replay_store: Optional[ReplayStore] = None,
        tolerance_seconds: int = 300,
        clock: Optional[Callable[[], float]] = None,
        max_candidate_signatures: int = MAX_CANDIDATE_SIGNATURES,
        endpoint_id: Optional[str] = None,
        replay_namespace: Optional[str] = None,
    ) -> None:
        if isinstance(secrets, (str, bytes, bytearray)) or not isinstance(secrets, Sequence):
            raise HookVerifyError("invalid_config", "secrets must be a sequence of strings")
        if not secrets:
            raise HookVerifyError("invalid_config", "at least one secret is required")
        prepared = []
        for index, secret in enumerate(secrets):
            if not isinstance(secret, str) or is_blank(secret):
                raise HookVerifyError("invalid_secret", "secret %d is empty or not a string" % index)
            prepared.append(secret)
        self._secrets = tuple(prepared)
        if not isinstance(max_candidate_signatures, int) or isinstance(max_candidate_signatures, bool):
            raise HookVerifyError("invalid_config", "max_candidate_signatures must be an integer")
        if max_candidate_signatures < 1 or max_candidate_signatures > MAX_CANDIDATE_SIGNATURES:
            raise HookVerifyError("invalid_config", "max_candidate_signatures must be 1..32")
        self.max_candidate_signatures = max_candidate_signatures
        if not isinstance(tolerance_seconds, int) or isinstance(tolerance_seconds, bool):
            raise HookVerifyError("invalid_config", "tolerance_seconds must be an integer")
        if tolerance_seconds < 0 or tolerance_seconds > 86400:
            raise HookVerifyError("invalid_config", "tolerance_seconds must be 0..86400")
        self.tolerance_seconds = tolerance_seconds
        if endpoint_id is not None and replay_namespace is not None:
            raise HookVerifyError("invalid_config", "pass only one of endpoint_id and replay_namespace")
        namespace_value = endpoint_id if endpoint_id is not None else replay_namespace
        endpoint_bytes = None
        if namespace_value is not None:
            if not isinstance(namespace_value, str) or not namespace_value.strip():
                raise HookVerifyError("invalid_config", "endpoint_id must be a non-empty string")
            if len(namespace_value) > 256 or any(ord(ch) < 32 or ord(ch) == 127 for ch in namespace_value):
                raise HookVerifyError("invalid_config", "endpoint_id must not contain control characters")
            try:
                endpoint_bytes = namespace_value.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise HookVerifyError("invalid_config", "endpoint_id must be valid UTF-8 text") from exc
        self.endpoint_id = namespace_value
        self.replay_namespace = namespace_value
        self._endpoint_id_bytes = endpoint_bytes

        self._provider = get_provider(provider)
        self.provider = self._provider.name
        prepared_keys = []
        for index, secret in enumerate(self._secrets):
            try:
                prepared_keys.append(_prepared_secret(secret, self.provider))
            except HookVerifyError as exc:
                if exc.code == "invalid_secret":
                    raise HookVerifyError(
                        "invalid_secret", "secret %d is not valid for provider %s" % (index, self.provider)
                    ) from exc
                raise
        self._prepared_secrets = tuple(prepared_keys)
        self._clock = clock if clock is not None else current_time
        if not callable(self._clock):
            raise HookVerifyError("invalid_config", "clock must be callable")
        # A timestamp may be accepted from tolerance before it to tolerance after
        # it, so the default store must remember a delivery for longer than both.
        self.replay_store = replay_store if replay_store is not None else MemoryReplayStore(
            ttl_seconds=max(600, 2 * tolerance_seconds + 1),
            clock=self._clock,
        )
        if not isinstance(self.replay_store, ReplayStore):
            raise HookVerifyError("invalid_config", "replay_store must implement ReplayStore")

    def _now(self) -> float:
        return float(self._clock())

    def _check_timestamp(self, timestamp: Optional[int], now: float) -> None:
        if timestamp is None:
            return
        if timestamp > 2 ** 63 - 1:
            raise HookVerifyError("invalid_timestamp", "timestamp is out of range")
        skew = abs(now - float(timestamp))
        if skew > float(self.tolerance_seconds):
            if timestamp > now:
                raise HookVerifyError("future_timestamp", "timestamp is too far in the future")
            raise HookVerifyError("stale_timestamp", "timestamp is too old")

    def verify(self, headers: Headers, raw_body: Union[bytes, bytearray, memoryview]) -> VerificationResult:
        """Verify a request or raise ``HookVerifyError``.

        ``raw_body`` must be ``bytes``, ``bytearray``, or ``memoryview``. Never
        pass a parsed dict, list, or re-serialized JSON: the exact bytes on the
        wire are the only valid HMAC input.
        """
        if not isinstance(headers, dict) and not hasattr(headers, "items"):
            raise HookVerifyError("invalid_headers", "headers must be a mapping")
        if isinstance(raw_body, (bytes, bytearray, memoryview)):
            body = bytes(raw_body)
        else:
            raise HookVerifyError(
                "invalid_body",
                "raw_body must be bytes, bytearray, or memoryview, not %s"
                % type(raw_body).__name__,
            )

        timestamp, candidates, payload = self._provider.parse(headers, body)
        if len(candidates) > self.max_candidate_signatures:
            raise HookVerifyError(
                "too_many_signatures",
                "at most %d candidate signatures are allowed" % self.max_candidate_signatures,
            )
        self._check_timestamp(timestamp, self._now())

        matched_index: Optional[int] = None
        matched_signature: Optional[bytes] = None
        for secret_index, prepared in enumerate(self._prepared_secrets):
            digest = hmac.new(prepared, payload, hashlib.sha256).digest()
            for candidate in candidates:
                # Length filtering happens before the constant-time primitive.
                if ct_equal(digest, candidate):
                    matched_index = secret_index
                    matched_signature = candidate
                    break
            if matched_index is not None:
                break

        if matched_index is None or matched_signature is None:
            raise HookVerifyError("invalid_signature", "no signature matched any configured secret")

        # Only post-auth do we touch replay state. The replay identity is the
        # canonical signed payload, never the signature or secret that matched.
        # Provider message IDs and timestamps are already inside that payload
        # for schemes that authenticate them. One delivery therefore consumes
        # exactly one atomic entry even when rotation secrets produce several
        # valid signatures for it.
        canonical = matched_signature.hex()
        payload_tag = hashlib.sha256(payload).hexdigest()
        if self.endpoint_id is None:
            replay_key = "%s:delivery:%s" % (self.provider, payload_tag)
        else:
            endpoint_hex = self._endpoint_id_bytes.hex()
            replay_key = "%s:endpointhex:%s:delivery:%s" % (self.provider, endpoint_hex, payload_tag)
        now = self._now()
        self.replay_store.check_and_store(replay_key, now)

        return VerificationResult(
            provider=self.provider,
            secret_index=matched_index,
            timestamp=timestamp,
            signature=canonical,
        )

    # Explicit alias for framework adapters that prefer a verb-first name.
    verify_request = verify
