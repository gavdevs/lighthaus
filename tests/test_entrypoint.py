import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_port(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"server did not listen on port {port}")


class EntrypointTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        from lighthaus.passwords import hash_password

        self.hmac_key = "entrypoint-hmac-key-0123456789abcdef0123456789"
        self.env = os.environ.copy()
        self.env.update(
            {
                "LIGHTHAUS_TUBEHAUS_URL": "http://127.0.0.1:3000",
                "LIGHTHAUS_STATE_DIR": self.tmp.name,
                "LIGHTHAUS_HMAC_KEY": self.hmac_key,
                "LIGHTHAUS_ADMIN_PASSWORD_HASH": hash_password(
                    "an entrypoint password", salt=b"\x04" * 16
                ),
                "LIGHTHAUS_BIND": "127.0.0.1",
                "LIGHTHAUS_PORT": str(free_port()),
                "LIGHTHAUS_PUBLIC_URL": "https://lighthaus.example.com",
            }
        )
        self.repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "lighthaus", *args],
            cwd=self.repo_root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=20,
        )

    def test_check_config_succeeds_without_leaking_secrets(self) -> None:
        result = self._run("--check-config")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(self.hmac_key, result.stdout + result.stderr)
        self.assertNotIn(self.env["LIGHTHAUS_ADMIN_PASSWORD_HASH"], result.stdout + result.stderr)

    def test_missing_config_fails_closed(self) -> None:
        for name in ("LIGHTHAUS_HMAC_KEY", "LIGHTHAUS_ADMIN_PASSWORD_HASH", "LIGHTHAUS_TUBEHAUS_URL"):
            env = self.env.copy()
            env.pop(name)
            result = subprocess.run(
                [sys.executable, "-m", "lighthaus"],
                cwd=self.repo_root,
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 2, name)
            self.assertIn(name, result.stderr)
            self.assertNotIn(self.hmac_key, result.stdout + result.stderr)

    def test_server_starts_serves_pairing_and_stops_cleanly(self) -> None:
        port = int(self.env["LIGHTHAUS_PORT"])
        process = subprocess.Popen(
            [sys.executable, "-m", "lighthaus"],
            cwd=self.repo_root,
            env=self.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            wait_for_port(port)
            body = json.dumps(
                {
                    "deviceLabel": "Entrypoint phone",
                    "deviceBearerDigest": "a" * 64,
                }
            ).encode("utf-8")
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/lightious/v1/pairings",
                data=body,
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(request, timeout=5) as response:
                self.assertEqual(response.status, 201)
                payload = json.loads(response.read())
            self.assertEqual(payload["verificationUrl"], "https://lighthaus.example.com/lightious/pair")
            self.assertTrue(os.path.exists(os.path.join(self.tmp.name, "lighthaus.db")))

            # A device call without a bearer is rejected with the old shape.
            try:
                urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/lightious/v1/sync", timeout=5
                )
                self.fail("expected 401")
            except urllib.error.HTTPError as exc:
                self.assertEqual(exc.code, 401)
                self.assertEqual(json.loads(exc.read()), {"error": "Invalid device credential."})
                exc.close()

            process.send_signal(signal.SIGTERM)
            output, _ = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, output)
            self.assertNotIn(self.hmac_key, output)
            self.assertNotIn(payload["pollSecret"], output)
            self.assertNotIn(payload["userCode"], output)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=5)

    def test_invalid_environment_exits_nonzero(self) -> None:
        self.env["LIGHTHAUS_HMAC_KEY"] = "too-short"
        result = self._run()
        self.assertEqual(result.returncode, 2)
        self.assertIn("LIGHTHAUS_HMAC_KEY", result.stderr)
        self.assertNotIn("too-short", result.stderr)

    def test_malformed_bracket_urls_exit_cleanly_without_traceback(self) -> None:
        cases = [
            ("LIGHTHAUS_TUBEHAUS_URL", "http://[::1"),
            ("LIGHTHAUS_TUBEHAUS_URL", "http://[bad]:3000"),
            ("LIGHTHAUS_PUBLIC_URL", "https://[bad"),
        ]
        for name, url in cases:
            env = self.env.copy()
            env[name] = url
            result = subprocess.run(
                [sys.executable, "-m", "lighthaus", "--check-config"],
                cwd=self.repo_root,
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 2, (name, url, result.stderr))
            self.assertIn(name, result.stderr)
            self.assertNotIn(url, result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertNotIn("Traceback", result.stdout)

    def test_malformed_admin_hash_exits_cleanly_without_traceback(self) -> None:
        from lighthaus.passwords import _b64encode

        salt = _b64encode(b"\x01" * 16)
        digest = _b64encode(b"\x02" * 32)
        for bad in (
            "scrypt$a$b$c$d",
            "scrypt$16384$8$1$c2FsdA",
            "scrypt$16384$8$1$c2FsdA$aGFzaA$extra",
            f"scrypt$n=65536,r=8,p=1${salt}${digest}",
            f"scrypt$n=16384,r=64,p=1${salt}${digest}",
        ):
            self.env["LIGHTHAUS_ADMIN_PASSWORD_HASH"] = bad
            result = self._run("--check-config")
            self.assertEqual(result.returncode, 2, bad)
            self.assertIn("LIGHTHAUS_ADMIN_PASSWORD_HASH", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertNotIn("Traceback", result.stdout)
            self.assertNotIn(bad, result.stdout + result.stderr)

    def test_hash_password_module_generates_usable_hash(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "lighthaus.hash_password"],
            cwd=self.repo_root,
            input="a sufficiently long password\n",
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        from lighthaus.config import Config, ConfigError

        self.env["LIGHTHAUS_ADMIN_PASSWORD_HASH"] = result.stdout.strip()
        config = Config.from_env(self.env)
        self.assertTrue(config.admin_password_hash.startswith("scrypt$"))
        short = subprocess.run(
            [sys.executable, "-m", "lighthaus.hash_password"],
            cwd=self.repo_root,
            input="short\n",
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(short.returncode, 2)


if __name__ == "__main__":
    unittest.main()
