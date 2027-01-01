import copy
import unittest

from lighthaus.config import Config, ConfigError
from lighthaus.passwords import SCRYPT_N, hash_password


def valid_env():
    return {
        "LIGHTHAUS_TUBEHAUS_URL": "http://tubehaus:3000/",
        "LIGHTHAUS_STATE_DIR": "/state",
        "LIGHTHAUS_HMAC_KEY": "k" * 48,
        "LIGHTHAUS_ADMIN_PASSWORD_HASH": hash_password("a long admin password", salt=b"\x02" * 16),
        "LIGHTHAUS_ACCOUNT_LABEL": "Lightious",
        "LIGHTHAUS_BIND": "0.0.0.0",
        "LIGHTHAUS_PORT": "8096",
        "LIGHTHAUS_PUBLIC_URL": "https://lighthaus.example.com",
    }


class ConfigTests(unittest.TestCase):
    def test_defaults_and_normalization(self) -> None:
        env = valid_env()
        env.pop("LIGHTHAUS_ACCOUNT_LABEL")
        env.pop("LIGHTHAUS_BIND")
        env.pop("LIGHTHAUS_PORT")
        env.pop("LIGHTHAUS_PUBLIC_URL")
        config = Config.from_env(env)
        self.assertEqual(config.tubehaus_url, "http://tubehaus:3000")
        self.assertEqual(config.account_label, "Lightious")
        self.assertEqual(config.bind, "0.0.0.0")
        self.assertEqual(config.port, 8096)
        self.assertEqual(config.public_url, "")
        self.assertEqual(config.verification_url, "/lightious/pair")
        self.assertEqual(config.db_path, "/state/lighthaus.db")

        env = valid_env()
        config = Config.from_env(env)
        self.assertEqual(
            config.verification_url, "https://lighthaus.example.com/lightious/pair"
        )

    def test_repr_redacts_secrets(self) -> None:
        config = Config.from_env(valid_env())
        text = repr(config)
        self.assertNotIn(config.hmac_key, text)
        self.assertNotIn(config.admin_password_hash, text)

    def test_missing_required_values_fail_closed(self) -> None:
        for name in (
            "LIGHTHAUS_TUBEHAUS_URL",
            "LIGHTHAUS_STATE_DIR",
            "LIGHTHAUS_HMAC_KEY",
            "LIGHTHAUS_ADMIN_PASSWORD_HASH",
        ):
            env = valid_env()
            env.pop(name)
            with self.assertRaises(ConfigError, msg=name) as context:
                Config.from_env(env)
            self.assertIn(name, str(context.exception))
            self.assertNotIn("k" * 48, str(context.exception))

    def test_weak_hmac_keys_rejected(self) -> None:
        for bad in ("short", "a" * 31, " " + "a" * 40, "CHANGE_ME" + "a" * 40, "insecure-" + "a" * 40):
            env = valid_env()
            env["LIGHTHAUS_HMAC_KEY"] = bad
            with self.assertRaises(ConfigError) as context:
                Config.from_env(env)
            self.assertNotIn(bad, str(context.exception))

    def test_admin_hash_must_be_strong_scrypt(self) -> None:
        for bad in ("", "plain", "scrypt$n=1024,r=8,p=1$c2FsdA$aGFzaA", "bcrypt$x$y$z"):
            env = valid_env()
            env["LIGHTHAUS_ADMIN_PASSWORD_HASH"] = bad
            with self.assertRaises(ConfigError):
                Config.from_env(env)

    def test_admin_hash_malformed_part_counts_raise_config_error(self) -> None:
        from lighthaus.passwords import _b64encode, parse_scrypt_hash

        salt = _b64encode(b"\x05" * 16)
        digest = _b64encode(b"\x06" * 32)
        positional = f"scrypt$16384$8$1${salt}${digest}"
        n, r, p, parsed_salt, parsed_digest = parse_scrypt_hash(positional)
        self.assertEqual((n, r, p), (16384, 8, 1))
        self.assertEqual(parsed_salt, b"\x05" * 16)
        self.assertEqual(parsed_digest, b"\x06" * 32)

        malformed = (
            "scrypt$a$b$c$d",
            "scrypt$16384$8$1$c2FsdA",
            "scrypt$16384$8$1$c2FsdA$aGFzaA$extra",
            f"scrypt$nope$8$1${salt}${digest}",
            f"scrypt$n=²,r=8,p=1${salt}${digest}",
            f"scrypt$n={'1' * 5000},r=8,p=1${salt}${digest}",
            f"scrypt$n=16384,n=16384,r=8,p=1${salt}${digest}",
            f"scrypt$n=16384,ln=14,r=8,p=1${salt}${digest}",
            f"scrypt$ln=14,n=16384,r=8,p=1${salt}${digest}",
            f"scrypt$n=16384,r=8,p=1,${salt}${digest}",
            f"scrypt$n=16384,r=8,p=1${salt}",
            f"scrypt$16384$8${salt}${digest}",
        )
        for bad in malformed:
            with self.assertRaises(ConfigError, msg=bad):
                env = valid_env()
                env["LIGHTHAUS_ADMIN_PASSWORD_HASH"] = bad
                Config.from_env(env)

    def test_urls_validated(self) -> None:
        bad_urls = [
            "tubehaus:3000",
            "ftp://tubehaus",
            "http://user:pass@tubehaus",
            "http://tubehaus/?x=1",
            "http://tubehaus/#frag",
            "http://tubehaus/ bad",
        ]
        for url in bad_urls:
            env = valid_env()
            env["LIGHTHAUS_TUBEHAUS_URL"] = url
            with self.assertRaises(ConfigError, msg=url):
                Config.from_env(env)

        for url in (
            "http://example.com",
            "ftp://example.com",
            "https://example.com/?q=1",
            "https://user:pass@example.com",
        ):
            env = valid_env()
            env["LIGHTHAUS_PUBLIC_URL"] = url
            with self.assertRaises(ConfigError, msg=url):
                Config.from_env(env)

        env = valid_env()
        env["LIGHTHAUS_PUBLIC_URL"] = "http://localhost:8096"
        self.assertEqual(Config.from_env(env).public_url, "http://localhost:8096")

    def test_malformed_bracket_urls_raise_config_error(self) -> None:
        cases = [
            ("LIGHTHAUS_TUBEHAUS_URL", "http://[::1"),
            ("LIGHTHAUS_TUBEHAUS_URL", "http://[bad]:3000"),
            ("LIGHTHAUS_PUBLIC_URL", "https://[bad"),
        ]
        for name, url in cases:
            env = valid_env()
            env[name] = url
            with self.assertRaises(ConfigError, msg=url) as context:
                Config.from_env(env)
            message = str(context.exception)
            self.assertIn(name, message)
            self.assertNotIn(url, message)

    def test_port_bind_label_and_ttl_validation(self) -> None:
        cases = {
            "LIGHTHAUS_PORT": ["0", "65536", "abc", " 80"],
            "LIGHTHAUS_BIND": ["bad host", "1.2.3.999", "host name!"],
            "LIGHTHAUS_ACCOUNT_LABEL": [" ", "bad\nlabel"],
            "LIGHTHAUS_PAIRING_TTL_MINUTES": ["0", "61", "ten"],
        }
        for name, values in cases.items():
            for value in values:
                env = valid_env()
                env[name] = value
                with self.assertRaises(ConfigError, msg=f"{name}={value!r}"):
                    Config.from_env(env)

    def test_environment_is_not_mutated(self) -> None:
        env = valid_env()
        snapshot = copy.deepcopy(env)
        Config.from_env(env)
        self.assertEqual(env, snapshot)

    def test_scrypt_roundtrip(self) -> None:
        from lighthaus.passwords import verify_password

        encoded = hash_password("correct horse battery staple", salt=b"\x03" * 16)
        self.assertTrue(encoded.startswith(f"scrypt$n={SCRYPT_N},r=8,p=1$"))
        self.assertTrue(verify_password("correct horse battery staple", encoded))
        self.assertFalse(verify_password("wrong password", encoded))
        self.assertFalse(verify_password("correct horse battery staple", "not-a-hash"))

    def test_accepted_scrypt_hashes_verify_and_over_budget_params_rejected(self) -> None:
        import hashlib

        from lighthaus.passwords import (
            SCRYPT_MAXMEM,
            ScryptHashError,
            _b64encode,
            parse_scrypt_hash,
            validate_scrypt_hash,
            verify_password,
        )

        salt = b"\x07" * 16
        password = "operator password"

        def encode(n: int, r: int, p: int) -> str:
            digest = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt,
                n=n,
                r=r,
                p=p,
                dklen=32,
                maxmem=SCRYPT_MAXMEM,
            )
            return f"scrypt$n={n},r={r},p={p}${_b64encode(salt)}${_b64encode(digest)}"

        # Stronger-than-default parameters that fit the verification budget
        # must be accepted and round-trip through verify_password.
        for n, r, p in ((32768, 8, 1), (16384, 31, 1), (16384, 8, 16), (32768, 8, 16)):
            encoded = encode(n, r, p)
            validate_scrypt_hash(encoded)
            self.assertEqual(parse_scrypt_hash(encoded)[:3], (n, r, p))
            self.assertTrue(verify_password(password, encoded), (n, r, p))
            self.assertFalse(verify_password("wrong password", encoded), (n, r, p))
            env = valid_env()
            env["LIGHTHAUS_ADMIN_PASSWORD_HASH"] = encoded
            self.assertEqual(Config.from_env(env).admin_password_hash, encoded)

        # Parameters OpenSSL's maxmem cannot compute (or that exceed the
        # advertised range) must be rejected by the parser and by
        # Config.from_env rather than accepted then failing login.
        excess = [
            f"scrypt$n=65536,r=8,p=1${_b64encode(salt)}${_b64encode(b'h' * 32)}",
            f"scrypt$n=16384,r=32,p=1${_b64encode(salt)}${_b64encode(b'h' * 32)}",
            f"scrypt$n=16384,r=64,p=1${_b64encode(salt)}${_b64encode(b'h' * 32)}",
            f"scrypt$n={1 << 20},r=8,p=1${_b64encode(salt)}${_b64encode(b'h' * 32)}",
            f"scrypt$n=16384,r=8,p={64}${_b64encode(salt)}${_b64encode(b'h' * 32)}",
        ]
        for encoded in excess:
            with self.assertRaises(ScryptHashError, msg=encoded):
                parse_scrypt_hash(encoded)
            self.assertFalse(verify_password(password, encoded), encoded)
            env = valid_env()
            env["LIGHTHAUS_ADMIN_PASSWORD_HASH"] = encoded
            with self.assertRaises(ConfigError, msg=encoded):
                Config.from_env(env)

        # The largest accepted r at the default n still fits the verification
        # budget that verify_password uses.
        self.assertLessEqual(128 * 31 * (16384 + 1 + 2), SCRYPT_MAXMEM)


if __name__ == "__main__":
    unittest.main()
