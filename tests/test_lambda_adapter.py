"""API Gateway event conversion and GitHub verification."""

import base64
import hashlib
import hmac
import unittest

from pyhookverify import HookVerifyError, WebhookVerifier
from pyhookverify.lambda_adapter import verify_event


class LambdaAdapterTests(unittest.TestCase):
    def setUp(self):
        self.verifier = WebhookVerifier(["test-secret"], "github", clock=lambda: 1700000000)

    def event(self, body):
        digest = hmac.new(b"test-secret", body, hashlib.sha256).hexdigest()
        return {"headers": {"X-Hub-Signature-256": "sha256=" + digest}}

    def test_plain_utf8_preserves_whitespace(self):
        text = '{ "message": "caf\u00e9" }\r\n'
        event = self.event(text.encode("utf-8"))
        event["body"] = text
        self.assertEqual(verify_event(self.verifier, event).provider, "github")

    def test_base64_decodes_once_even_when_payload_looks_encoded(self):
        for raw in (b"YWJj", b"\xff\x00", b""):
            with self.subTest(raw=raw):
                event = self.event(raw)
                event.update(body=base64.b64encode(raw).decode("ascii"), isBase64Encoded=True)
                self.assertEqual(verify_event(self.verifier, event).provider, "github")

    def test_false_flag_preserves_base64_looking_text(self):
        event = self.event(b"YWJj")
        event.update(body="YWJj", isBase64Encoded=False)
        self.assertEqual(verify_event(self.verifier, event).secret_index, 0)

    def test_invalid_body(self):
        for body, encoded in (({}, False), ([], True), (None, False), ("bad!", True),
                              ("Zg", True), ("YWJj", "false"), ("\ud800", False)):
            with self.subTest(body=body, encoded=encoded):
                with self.assertRaises(HookVerifyError) as cm:
                    verify_event(self.verifier, {"body": body, "isBase64Encoded": encoded})
                self.assertEqual(cm.exception.code, "invalid_body")

    def test_invalid_event(self):
        for event in (None, [], "event", 1):
            with self.subTest(event=event), self.assertRaises(HookVerifyError) as cm:
                verify_event(self.verifier, event)
            self.assertEqual(cm.exception.code, "invalid_body")

    def test_multi_value_headers_preserve_repeated_values(self):
        event = self.event(b"test")
        event["body"] = "test"
        signature = event["headers"]["X-Hub-Signature-256"]
        event["multiValueHeaders"] = {"x-hub-signature-256": [signature, signature]}
        with self.assertRaises(HookVerifyError) as cm:
            verify_event(self.verifier, event)
        self.assertEqual(cm.exception.code, "duplicate_header")
        event["multiValueHeaders"] = {"x-hub-signature-256": [signature]}
        self.assertEqual(verify_event(self.verifier, event).provider, "github")

    def test_invalid_header_mappings(self):
        for key in ("headers", "multiValueHeaders"):
            with self.subTest(key=key), self.assertRaises(HookVerifyError) as cm:
                verify_event(self.verifier, {"body": "test", key: ["invalid"]})
            self.assertEqual(cm.exception.code, "invalid_headers")

    def test_other_multi_value_headers_do_not_hide_single_headers(self):
        event = self.event(b"test")
        event.update(body="test", multiValueHeaders={"Accept": ["text/plain"]})
        self.assertEqual(verify_event(self.verifier, event).provider, "github")
