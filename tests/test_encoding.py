"""Strict decoding and constant-time comparison tests."""

import base64
import random
import unittest

from pyhookverify import HookVerifyError, ct_equal, decode_base64, decode_hex, parse_timestamp


class HexTests(unittest.TestCase):
    def test_valid_lower(self):
        self.assertEqual(decode_hex("00ff10"), b"\x00\xff\x10")

    def test_valid_upper(self):
        self.assertEqual(decode_hex("00FF10"), b"\x00\xff\x10")

    def test_odd_length_rejected(self):
        with self.assertRaises(HookVerifyError) as cm:
            decode_hex("abc")
        self.assertEqual(cm.exception.code, "invalid_encoding")

    def test_empty_rejected(self):
        with self.assertRaises(HookVerifyError):
            decode_hex("")

    def test_0x_prefix_rejected(self):
        with self.assertRaises(HookVerifyError):
            decode_hex("0xff")

    def test_whitespace_rejected(self):
        with self.assertRaises(HookVerifyError):
            decode_hex("aa bb")

    def test_trailing_newline_rejected(self):
        with self.assertRaises(HookVerifyError):
            decode_hex("aabb\n")

    def test_non_string_rejected(self):
        with self.assertRaises(HookVerifyError):
            decode_hex(b"aabb")

    def test_unicode_hexlike_rejected(self):
        with self.assertRaises(HookVerifyError):
            decode_hex("ааbb")

    def test_field_name_in_error(self):
        with self.assertRaises(HookVerifyError) as cm:
            decode_hex("zz", "signature")
        self.assertIn("signature", cm.exception.message)


class Base64Tests(unittest.TestCase):
    def test_valid_padded(self):
        self.assertEqual(decode_base64("Zg=="), b"f")

    def test_valid_no_padding_needed(self):
        self.assertEqual(decode_base64("Zm9v"), b"foo")

    def test_valid_two_pads(self):
        self.assertEqual(decode_base64("Zm8="), b"fo")

    def test_unpadded_rejected(self):
        with self.assertRaises(HookVerifyError) as cm:
            decode_base64("Zg")
        self.assertEqual(cm.exception.code, "invalid_encoding")

    def test_extra_padding_rejected(self):
        with self.assertRaises(HookVerifyError):
            decode_base64("Zg===")

    def test_noncanonical_padding_bits_rejected(self):
        # 'Zh==' has nonzero slack bits and decodes to the same byte as 'Zg=='.
        with self.assertRaises(HookVerifyError) as cm:
            decode_base64("Zh==")
        self.assertIn("padding bits", cm.exception.message)

    def test_noncanonical_two_pad_bits_rejected(self):
        # 'aa==' has nonzero slack bits; re-encoding the decoded byte yields
        # a different final character, so the canonical check must reject it.
        with self.assertRaises(HookVerifyError) as cm:
            decode_base64("aa==")
        self.assertIn("padding bits", cm.exception.message)

    def test_urlsafe_alphabet_rejected(self):
        with self.assertRaises(HookVerifyError):
            decode_base64("a-b_")

    def test_whitespace_rejected(self):
        with self.assertRaises(HookVerifyError):
            decode_base64("Zm8 =")

    def test_embedded_newline_rejected(self):
        with self.assertRaises(HookVerifyError):
            decode_base64("Zm8=\n")

    def test_empty_rejected(self):
        with self.assertRaises(HookVerifyError):
            decode_base64("")

    def test_trailing_garbage_rejected(self):
        with self.assertRaises(HookVerifyError):
            decode_base64("Zm8=!!")

    def test_non_string_rejected(self):
        with self.assertRaises(HookVerifyError):
            decode_base64(b"Zg==")


HEX_ALPHABET = "0123456789abcdefABCDEF"
B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
WHITESPACE = " \t\r\n\x0b\x0c"
# Empty, short, and both sides of the 3 and 4 character groups and of common digest and block sizes.
LENGTHS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65]


class DecoderPropertyTests(unittest.TestCase):
    """Seeded checks over many generated values. Every run sees the same ones."""

    def setUp(self):
        self.rng = random.Random(0)

    def random_bytes(self, length):
        return bytes(self.rng.randrange(256) for _ in range(length))

    def insert(self, text, extra):
        at = self.rng.randrange(len(text) + 1)
        return text[:at] + extra + text[at:]

    def assert_rejected(self, decode, value):
        with self.subTest(decoder=decode.__name__, value=value):
            with self.assertRaises(HookVerifyError) as cm:
                decode(value)
            self.assertEqual(cm.exception.code, "invalid_encoding")

    def test_canonical_values_round_trip(self):
        for length in LENGTHS[1:]:
            for _ in range(10):
                raw = self.random_bytes(length)
                encoded = base64.b64encode(raw).decode("ascii")
                self.assertEqual(decode_base64(encoded), raw)
                mixed = "".join(self.rng.choice((c, c.upper())) for c in raw.hex())
                self.assertEqual(decode_hex(mixed), raw)

    def test_damaged_hex_is_rejected(self):
        self.assert_rejected(decode_hex, "")
        for length in LENGTHS[1:]:
            valid = self.random_bytes(length).hex()
            self.assert_rejected(decode_hex, valid[:-1])
            # Two characters keep the length even, so the alphabet check has to catch these.
            for bad in (self.rng.choice(WHITESPACE), self.rng.choice("gGzZxX-_+/=")):
                self.assert_rejected(decode_hex, self.insert(valid, bad + self.rng.choice(HEX_ALPHABET)))

    def test_damaged_base64_is_rejected(self):
        self.assert_rejected(decode_base64, "")
        for length in LENGTHS[1:]:
            valid = base64.b64encode(self.random_bytes(length)).decode("ascii")
            self.assert_rejected(decode_base64, valid[:-1])
            self.assert_rejected(decode_base64, valid + "=")
            self.assert_rejected(decode_base64, valid + "====")
            # Four characters keep the length a multiple of 4, so the alphabet check has to catch these.
            for bad in (self.rng.choice(WHITESPACE), self.rng.choice("-_.!")):
                filler = "".join(self.rng.choice(B64_ALPHABET) for _ in range(3))
                self.assert_rejected(decode_base64, self.insert(valid, bad + filler))

    def test_every_nonzero_slack_bit_is_rejected(self):
        # One leftover byte leaves 4 unused bits in the last character, two leave 2.
        for tail, slack in ((1, 16), (2, 4)):
            for length in (tail, tail + 3, tail + 30, tail + 63):
                encoded = base64.b64encode(self.random_bytes(length)).decode("ascii")
                body, padding = encoded.rstrip("="), "=" * (3 - tail)
                last = B64_ALPHABET.index(body[-1])
                self.assertEqual(last % slack, 0)
                for bits in range(1, slack):
                    self.assert_rejected(decode_base64, body[:-1] + B64_ALPHABET[last + bits] + padding)

    def test_random_strings_are_canonical_or_rejected(self):
        accepted = {"hex": 0, "base64": 0}
        rejected = {"hex": 0, "base64": 0}
        for name, decode, alphabet in (
            ("hex", decode_hex, HEX_ALPHABET + "g "),
            ("base64", decode_base64, B64_ALPHABET + "==- "),
        ):
            for _ in range(3000):
                length = self.rng.randrange(13)
                value = "".join(self.rng.choice(alphabet) for _ in range(length))
                try:
                    decoded = decode(value)
                except HookVerifyError as error:
                    self.assertEqual(error.code, "invalid_encoding")
                    rejected[name] += 1
                    continue
                accepted[name] += 1
                if name == "hex":
                    self.assertEqual(decoded.hex(), value.lower())
                else:
                    self.assertEqual(base64.b64encode(decoded).decode("ascii"), value)
        for name in accepted:
            self.assertGreater(accepted[name], 0)
            self.assertGreater(rejected[name], 0)


class TimestampTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(parse_timestamp("1700000000"), 1700000000)

    def test_zero(self):
        self.assertEqual(parse_timestamp("0"), 0)

    def test_negative_rejected(self):
        with self.assertRaises(HookVerifyError) as cm:
            parse_timestamp("-1")
        self.assertEqual(cm.exception.code, "invalid_timestamp")

    def test_plus_sign_rejected(self):
        with self.assertRaises(HookVerifyError):
            parse_timestamp("+123")

    def test_float_rejected(self):
        with self.assertRaises(HookVerifyError):
            parse_timestamp("1.5")

    def test_exponent_rejected(self):
        with self.assertRaises(HookVerifyError):
            parse_timestamp("1e9")

    def test_hex_rejected(self):
        with self.assertRaises(HookVerifyError):
            parse_timestamp("0x10")

    def test_unicode_digits_rejected(self):
        with self.assertRaises(HookVerifyError):
            parse_timestamp("１２３")

    def test_empty_rejected(self):
        with self.assertRaises(HookVerifyError):
            parse_timestamp("")

    def test_huge_rejected(self):
        with self.assertRaises(HookVerifyError):
            parse_timestamp("9" * 30)

    def test_digit_run_longer_than_cpython_int_limit_rejected(self):
        # CPython 3.11+ raises ValueError from int() past 4300 digits unless the
        # length is checked first; the error must stay a HookVerifyError on every
        # supported interpreter.
        with self.assertRaises(HookVerifyError) as cm:
            parse_timestamp("9" * 5000)
        self.assertEqual(cm.exception.code, "invalid_timestamp")

    def test_max_int64_accepted(self):
        self.assertEqual(parse_timestamp("9223372036854775807"), 2 ** 63 - 1)

    def test_above_max_int64_rejected(self):
        with self.assertRaises(HookVerifyError) as cm:
            parse_timestamp("9223372036854775808")
        self.assertEqual(cm.exception.code, "invalid_timestamp")


class ConstantTimeTests(unittest.TestCase):
    def test_equal(self):
        self.assertTrue(ct_equal(b"abc", b"abc"))

    def test_different_same_length(self):
        self.assertFalse(ct_equal(b"abc", b"abd"))

    def test_different_length(self):
        self.assertFalse(ct_equal(b"abc", b"abcd"))

    def test_empty_equal(self):
        self.assertTrue(ct_equal(b"", b""))

    def test_bytes_only(self):
        self.assertFalse(ct_equal("abc", "abc"))
        self.assertFalse(ct_equal(bytearray(b"abc"), b"abc"))


if __name__ == "__main__":
    unittest.main()
