import unittest

from lighthaus import crypto


class UserCodeTests(unittest.TestCase):
    def test_generate_user_code_shape_and_alphabet(self) -> None:
        codes = [crypto.generate_user_code() for _ in range(32)]
        for code in codes:
            self.assertRegex(code, r"^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$")
            self.assertNotRegex(code, r"[ILOU]")
        self.assertGreater(len(set(codes)), 1)

    def test_normalize_aliases_and_separators(self) -> None:
        self.assertEqual(crypto.normalize_user_code(" o1il-abcd-efgh "), "0111ABCDEFGH")
        self.assertEqual(crypto.normalize_user_code("s b-z 2 3 4 5 6 7 8 9 a"), "SBZ23456789A")
        self.assertEqual(crypto.format_user_code("o1il abcd efgh"), "0111-ABCD-EFGH")

    def test_rejects_invalid_or_wrong_length(self) -> None:
        self.assertIsNone(crypto.normalize_user_code("ABCD-EFGH-JKM"))
        self.assertIsNone(crypto.normalize_user_code("ABCD-EFGH-JKMN-P"))
        self.assertIsNone(crypto.normalize_user_code("ABCU-EFGH-JKMN"))
        self.assertIsNone(crypto.normalize_user_code("ABCD_EFGH_JKMN"))


class BearerTests(unittest.TestCase):
    def test_generated_bearers(self) -> None:
        poll = [crypto.generate_poll_secret() for _ in range(16)]
        device = [crypto.generate_device_bearer() for _ in range(16)]
        for secret in poll:
            self.assertRegex(secret, r"^lpt_poll_[A-Za-z0-9_-]{43}$")
            self.assertTrue(crypto.valid_poll_secret(secret))
            self.assertFalse(crypto.valid_device_bearer(secret))
        for bearer in device:
            self.assertRegex(bearer, r"^lpt_device_[A-Za-z0-9_-]{43}$")
            self.assertTrue(crypto.valid_device_bearer(bearer))
            self.assertFalse(crypto.valid_poll_secret(bearer))
        self.assertEqual(len(set(poll)), len(poll))
        self.assertEqual(len(set(device)), len(device))

    def test_rejects_malformed_bearers(self) -> None:
        poll = crypto.generate_poll_secret()
        device = crypto.generate_device_bearer()
        self.assertFalse(crypto.valid_poll_secret(poll + "A"))
        self.assertFalse(crypto.valid_device_bearer(device[:-1] + "B"))
        self.assertFalse(crypto.valid_device_bearer(""))

    def test_device_bearer_digest_vector(self) -> None:
        bearer = "lpt_device_" + "A" * 43
        digest = crypto.device_bearer_digest(bearer)
        self.assertEqual(
            digest,
            "ab4bc1907dd011a72fcf10f36082e3e33c20285615049f5f778fec1edd0b2f73",
        )
        self.assertTrue(crypto.valid_device_bearer_digest(digest))
        self.assertTrue(crypto.valid_device_bearer_matches(bearer, digest))
        self.assertFalse(crypto.valid_device_bearer_matches(bearer, "0" * 64))
        self.assertFalse(crypto.valid_device_bearer_matches(bearer, digest.upper()))
        self.assertFalse(crypto.valid_device_bearer_digest("f" * 63))

    def test_authorization_bearer_digest(self) -> None:
        bearer = "lpt_device_" + "A" * 43
        expected = crypto.device_bearer_digest(bearer)
        self.assertEqual(crypto.authorization_bearer_digest(f"Bearer {bearer}"), expected)
        self.assertEqual(crypto.authorization_bearer_digest(f"bearer {bearer}"), expected)
        for header in (
            None,
            bearer,
            f"Basic {bearer}",
            f"Bearer  {bearer}",
            f"Bearer {bearer} ",
            "Bearer " + crypto.generate_poll_secret(),
        ):
            self.assertIsNone(crypto.authorization_bearer_digest(header), header)


class DigestTests(unittest.TestCase):
    def test_user_code_digest_is_domain_separated_and_normalized(self) -> None:
        canonical = crypto.user_code_digest("server key", "0111-ABCD-EFGH")
        aliased = crypto.user_code_digest("server key", "o1il abcd efgh")
        self.assertIsNotNone(canonical)
        self.assertEqual(canonical, aliased)
        self.assertRegex(canonical, r"^[0-9a-f]{64}$")
        self.assertNotEqual(crypto.user_code_digest("another key", "0111-ABCD-EFGH"), canonical)
        self.assertIsNone(crypto.user_code_digest("server key", "invalid!"))

    def test_poll_digest_separate_domain(self) -> None:
        secret = crypto.generate_poll_secret()
        digest = crypto.poll_secret_digest("server key", secret)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertNotEqual(digest, crypto.user_code_digest("server key", secret))
        self.assertIsNone(crypto.poll_secret_digest("server key", "lpt_poll_short"))

    def test_canonical_hmac_helper(self) -> None:
        first = crypto.canonical_hmac_hex("key", "domain:v1", "a", "b", "c")
        second = crypto.canonical_hmac_hex("key", "domain:v1", "a", "b", "c")
        self.assertEqual(first, second)
        self.assertRegex(first, r"^[0-9a-f]{64}$")
        self.assertNotEqual(
            first, crypto.canonical_hmac_hex("key", "domain:v1", "a", "bc")
        )
        self.assertNotEqual(
            first, crypto.canonical_hmac_hex("key", "domain:v2", "a", "b", "c")
        )
        self.assertTrue(crypto.constant_time_compare(first, second))
        tampered = ("1" if second[0] == "0" else "0") + second[1:]
        self.assertFalse(crypto.constant_time_compare(first, tampered))

    def test_account_display(self) -> None:
        self.assertEqual(crypto.account_display(" gav@example.com "), "ga…@example.com")
        self.assertEqual(crypto.account_display("x@example.com"), "x…@example.com")
        self.assertEqual(crypto.account_display("gav"), "gav")
        self.assertEqual(crypto.account_display("not@an@email"), "not@an@email")


if __name__ == "__main__":
    unittest.main()
