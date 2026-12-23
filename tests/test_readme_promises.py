"""Behaviour the README promises, checked through the public API."""

import base64
import hashlib
import hmac
import unittest

from pyhookverify import (
    HookVerifyError,
    MemoryReplayStore,
    Provider,
    WebhookVerifier,
    get_provider,
    register_provider,
    registered_providers,
)

NOW = 1_800_000_000
KEY = b"0123456789abcdef01234567"


def digest(key, payload):
    return hmac.new(key, payload, hashlib.sha256).digest()


def stripe_headers(timestamp, body=b"{}"):
    signature = digest(b"secret", str(timestamp).encode() + b"." + body).hex()
    return {"Stripe-Signature": "t=%d,v1=%s" % (timestamp, signature)}


class ProviderNameCaseTests(unittest.TestCase):
    def test_provider_registered_with_capitals_can_be_used(self):
        register_provider(Provider("ReadmeCase", lambda h, b: (None, [digest(b"s", b)], b)))
        for name in ("ReadmeCase", "readmecase", "READMECASE"):
            with self.subTest(name=name):
                self.assertEqual(WebhookVerifier(["s"], name).provider, "ReadmeCase")
        self.assertIn("ReadmeCase", registered_providers())

    def test_same_name_in_another_case_is_a_duplicate(self):
        with self.assertRaises(HookVerifyError) as cm:
            register_provider(Provider("GitHub", lambda h, b: (None, [], b)))
        self.assertEqual(cm.exception.code, "duplicate_provider")
        self.assertTrue(get_provider("github").builtin)


class ReplayWindowTests(unittest.TestCase):
    def replay_result(self, tolerance, age):
        clock = [float(NOW)]
        verifier = WebhookVerifier(["secret"], "stripe", tolerance_seconds=tolerance, clock=lambda: clock[0])
        headers = stripe_headers(NOW + tolerance)
        verifier.verify(headers, b"{}")
        clock[0] = float(NOW + age)
        with self.assertRaises(HookVerifyError) as cm:
            verifier.verify(headers, b"{}")
        return cm.exception.code

    def test_default_store_remembers_a_delivery_while_its_timestamp_is_accepted(self):
        for tolerance, age in ((300, 599), (300, 600), (3600, 601), (3600, 7200), (86400, 172800)):
            with self.subTest(tolerance=tolerance, age=age):
                self.assertEqual(self.replay_result(tolerance, age), "replay")

    def test_delivery_is_stale_once_the_window_is_over(self):
        self.assertEqual(self.replay_result(3600, 7201), "stale_timestamp")

    def test_a_store_passed_in_keeps_its_own_lifetime(self):
        store = MemoryReplayStore(ttl_seconds=5)
        verifier = WebhookVerifier(["secret"], "stripe", replay_store=store)
        self.assertEqual(verifier.replay_store.ttl_seconds, 5.0)


class SvixHeaderTests(unittest.TestCase):
    def setUp(self):
        self.verifier = WebhookVerifier(
            ["whsec_" + base64.b64encode(KEY).decode()], "svix", clock=lambda: NOW
        )
        signature = digest(KEY, b"msg_1." + str(NOW).encode() + b".{}")
        self.values = ("msg_1", str(NOW), "v1," + base64.b64encode(signature).decode())

    def headers(self, prefix):
        return dict(zip((prefix + "id", prefix + "timestamp", prefix + "signature"), self.values))

    def test_svix_branded_headers_are_accepted(self):
        self.assertEqual(self.verifier.verify(self.headers("Svix-"), b"{}").provider, "svix")

    def test_same_delivery_under_the_other_header_names_is_a_replay(self):
        self.verifier.verify(self.headers("svix-"), b"{}")
        with self.assertRaises(HookVerifyError) as cm:
            self.verifier.verify(self.headers("webhook-"), b"{}")
        self.assertEqual(cm.exception.code, "replay")

    def test_the_two_header_sets_are_never_mixed(self):
        headers = self.headers("svix-")
        headers["webhook-id"] = "msg_1"
        with self.assertRaises(HookVerifyError) as cm:
            self.verifier.verify(headers, b"{}")
        self.assertEqual(cm.exception.code, "missing_header")

    def test_no_headers_at_all_is_a_missing_header(self):
        with self.assertRaises(HookVerifyError) as cm:
            self.verifier.verify({}, b"{}")
        self.assertEqual(cm.exception.code, "missing_header")

    def test_message_id_that_is_not_text_is_a_clean_error(self):
        headers = self.headers("webhook-")
        headers["webhook-id"] = "\udc80"
        with self.assertRaises(HookVerifyError) as cm:
            self.verifier.verify(headers, b"{}")
        self.assertEqual(cm.exception.code, "invalid_encoding")


class OddInputTests(unittest.TestCase):
    def test_repeated_header_counts_whatever_its_type(self):
        good = "sha256=" + digest(b"s", b"{}").hex()
        for headers in (
            {"X-Hub-Signature-256": [good, b"sha256=00"]},
            {"X-Hub-Signature-256": good, "x-hub-signature-256": b"sha256=00"},
        ):
            with self.subTest(headers=headers):
                with self.assertRaises(HookVerifyError) as cm:
                    WebhookVerifier(["s"], "github").verify(headers, b"{}")
                self.assertEqual(cm.exception.code, "duplicate_header")

    def test_secret_that_is_not_text_is_a_clean_error(self):
        with self.assertRaises(HookVerifyError) as cm:
            WebhookVerifier(["abc\udcff"], "github")
        self.assertEqual(cm.exception.code, "invalid_secret")

    def test_same_body_at_two_endpoints_is_two_deliveries(self):
        store = MemoryReplayStore()
        headers = {"X-Shopify-Hmac-Sha256": base64.b64encode(digest(b"s", b"{}")).decode()}
        for topic in ("orders/create", "orders/paid"):
            WebhookVerifier(["s"], "shopify", replay_store=store, endpoint_id=topic).verify(headers, b"{}")
        self.assertEqual(len(store), 2)


if __name__ == "__main__":
    unittest.main()
