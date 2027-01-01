import socket
import unittest

from lighthaus import crypto
from lighthaus.http_app import ROUTES, IMPLEMENTED_ACTIONS, FIXED_DENY_ACTIONS

from tests.helpers import ServerTestCase


class RouteInventoryTests(unittest.TestCase):
    def test_complete_fifteen_route_inventory(self) -> None:
        expected = {
            ("POST", "/api/lightious/v1/pairings"),
            ("GET", "/api/lightious/v1/pairings/:id"),
            ("POST", "/api/lightious/v1/pairings/:id/activate"),
            ("GET", "/api/lightious/v1/sync"),
            ("GET", "/api/lightious/v1/feed"),
            ("GET", "/api/lightious/v1/history"),
            ("POST", "/api/lightious/v1/history/:id"),
            ("GET", "/api/lightious/v1/popular"),
            ("GET", "/api/lightious/v1/search"),
            ("GET", "/api/lightious/v1/channel-feed"),
            ("GET", "/api/lightious/v1/channels/:ucid/videos"),
            ("GET", "/api/lightious/v1/channels/:ucid/search"),
            ("GET", "/api/lightious/v1/videos/:id"),
            ("GET", "/api/lightious/v1/media"),
            ("OPTIONS", "/api/lightious/v1/media"),
        }
        self.assertEqual(len(ROUTES), 15)
        self.assertEqual(set(ROUTES), expected)
        self.assertEqual(
            IMPLEMENTED_ACTIONS,
            {"create_pairing", "pairing_status", "activate_pairing", "sync"},
        )
        self.assertEqual(FIXED_DENY_ACTIONS, {"feed", "history", "popular", "search"})


class RouteBehaviourTests(ServerTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.profile_id = self.seed_profile("a" * 32, account_label="Lightious")
        self.bearer = crypto.generate_device_bearer()
        self.device_id = self.seed_device("d" * 32, self.profile_id, self.bearer)
        self.headers = {"Authorization": f"Bearer {self.bearer}"}

    def test_fixed_discovery_routes_forbid_with_device(self) -> None:
        for path in (
            "/api/lightious/v1/feed",
            "/api/lightious/v1/history",
            "/api/lightious/v1/popular",
            "/api/lightious/v1/search",
        ):
            status, headers, payload = self.request_json(
                "GET", path, headers=self.headers
            )
            self.assertEqual(status, 403, path)
            self.assertEqual(
                payload,
                {"error": "Open discovery is no longer available in Lightious."},
                path,
            )
            self.assertEqual(headers["Content-Type"], "application/json")
            self.assertEqual(headers["Cache-Control"], "no-store")

    def test_fixed_discovery_routes_require_device_auth(self) -> None:
        for path in (
            "/api/lightious/v1/feed",
            "/api/lightious/v1/history",
            "/api/lightious/v1/popular",
            "/api/lightious/v1/search",
        ):
            status, headers, payload = self.request_json("GET", path)
            self.assertEqual(status, 401, path)
            self.assertEqual(payload, {"error": "Invalid device credential."})
            self.assertEqual(
                headers["WWW-Authenticate"],
                'Bearer realm="Lightious", error="invalid_token"',
            )

    def test_later_ticket_routes_require_device_then_old_error_shape(self) -> None:
        paths = [
            ("GET", "/api/lightious/v1/channel-feed"),
            ("GET", "/api/lightious/v1/channels/UC_x5XG1OV2P6uZZ5FSM9Ttw/videos"),
            ("GET", "/api/lightious/v1/channels/UC_x5XG1OV2P6uZZ5FSM9Ttw/search"),
            ("GET", "/api/lightious/v1/videos/dQw4w9WgXcQ"),
            ("POST", "/api/lightious/v1/history/dQw4w9WgXcQ"),
        ]
        for method, path in paths:
            status, _, payload = self.request_json(method, path)
            self.assertEqual(status, 401, path)
            self.assertEqual(payload, {"error": "Invalid device credential."}, path)
            status, _, payload = self.request_json(method, path, headers=self.headers)
            self.assertEqual(status, 501, path)
            self.assertEqual(set(payload), {"error"}, path)
            self.assertIsInstance(payload["error"], str)
            self.assertTrue(payload["error"], path)

    def test_media_options_and_unimplemented_media(self) -> None:
        status, headers, raw = self.request(
            "OPTIONS", "/api/lightious/v1/media"
        )
        self.assertEqual(status, 204)
        self.assertEqual(raw, b"")
        self.assertEqual(headers["Allow"], "GET, HEAD, OPTIONS")
        self.assertEqual(headers["Cache-Control"], "no-store")
        # RFC 7230 §3.3.2: no Content-Length on a 204 response.
        self.assertIsNone(headers["Content-Length"])

        status, headers, payload = self.request_json("GET", "/api/lightious/v1/media")
        self.assertEqual(status, 401)
        self.assertEqual(payload, {"error": "Invalid or expired media capability."})
        self.assertEqual(
            headers["WWW-Authenticate"],
            'Bearer realm="Lightious media", error="invalid_token"',
        )

    def test_unknown_api_routes_and_methods_404(self) -> None:
        cases = [
            ("GET", "/api/lightious/v1"),
            ("GET", "/api/lightious/v1/future-endpoint"),
            ("GET", "/api/lightious/v1/pairings"),
            ("GET", "/api/lightious/v1/pairings/" + "a" * 32 + "/activate"),
            ("DELETE", "/api/lightious/v1/sync"),
            ("POST", "/api/lightious/v1/sync"),
            ("GET", "/api/v1/search?q=x"),
        ]
        for method, path in cases:
            status, headers, payload = self.request_json(
                method, path, headers=self.headers
            )
            self.assertEqual(status, 404, f"{method} {path}")
            self.assertEqual(payload, {"error": "Not found."}, f"{method} {path}")
            self.assertEqual(headers["Content-Type"], "application/json", path)
            self.assertEqual(headers["X-Robots-Tag"], "noindex, nofollow", path)
            self.assertEqual(headers["Cache-Control"], "no-store", path)

    def test_non_api_unknown_routes_match_old_hide_route(self) -> None:
        for method, path in (
            ("GET", "/"),
            ("GET", "/lightious"),
            ("GET", "/lightious/library"),
            ("GET", "/robots.txt"),
            ("POST", "/somewhere/else"),
        ):
            status, headers, raw = self.request(method, path, headers=self.headers)
            self.assertEqual(status, 404, f"{method} {path}")
            self.assertEqual(raw, b"Not found.", f"{method} {path}")
            self.assertEqual(
                headers["Content-Type"], "text/plain; charset=utf-8", path
            )
            self.assertEqual(headers["X-Robots-Tag"], "noindex, nofollow", path)
            self.assertEqual(headers["Cache-Control"], "no-store", path)

        status, headers, raw = self.request("HEAD", "/")
        self.assertEqual(status, 404)
        self.assertEqual(raw, b"")
        self.assertEqual(headers["X-Robots-Tag"], "noindex, nofollow")
        self.assertIsNone(headers["Content-Type"])

    def test_unknown_lightious_api_paths_require_device_bearer_first(self) -> None:
        for method, path in (
            ("GET", "/api/lightious/v1"),
            ("GET", "/api/lightious/v1/future-endpoint"),
            ("DELETE", "/api/lightious/v1/sync"),
            ("POST", "/api/lightious/v1/sync"),
        ):
            status, headers, payload = self.request_json(method, path)
            self.assertEqual(status, 401, f"{method} {path}")
            self.assertEqual(payload, {"error": "Invalid device credential."})
            self.assertEqual(
                headers["WWW-Authenticate"],
                'Bearer realm="Lightious", error="invalid_token"',
            )
            status, _, payload = self.request_json(method, path, headers=self.headers)
            self.assertEqual(status, 404, f"{method} {path}")
            self.assertEqual(payload, {"error": "Not found."})

    def test_all_device_routes_reject_missing_bearer(self) -> None:
        routes = [
            ("GET", "/api/lightious/v1/sync"),
            ("GET", "/api/lightious/v1/feed"),
            ("GET", "/api/lightious/v1/history"),
            ("POST", "/api/lightious/v1/history/dQw4w9WgXcQ"),
            ("GET", "/api/lightious/v1/popular"),
            ("GET", "/api/lightious/v1/search"),
            ("GET", "/api/lightious/v1/channel-feed"),
            ("GET", "/api/lightious/v1/channels/UC_x5XG1OV2P6uZZ5FSM9Ttw/videos"),
            ("GET", "/api/lightious/v1/channels/UC_x5XG1OV2P6uZZ5FSM9Ttw/search"),
            ("GET", "/api/lightious/v1/videos/dQw4w9WgXcQ"),
        ]
        for method, path in routes:
            status, headers, payload = self.request_json(method, path)
            self.assertEqual(status, 401, f"{method} {path}")
            self.assertEqual(payload, {"error": "Invalid device credential."})
            self.assertEqual(
                headers["WWW-Authenticate"],
                'Bearer realm="Lightious", error="invalid_token"',
            )

    def test_malformed_pairing_ids_follow_old_access_ordering(self) -> None:
        malformed = [
            "not-a-pairing-id",
            "a" * 31,
            "a" * 33,
            "A" * 32,
            "g" * 32,
        ]
        from lighthaus import crypto as crypto_module

        poll_secret = crypto_module.generate_poll_secret()
        for pairing_id in malformed:
            for method, path in (
                ("GET", f"/api/lightious/v1/pairings/{pairing_id}"),
                ("POST", f"/api/lightious/v1/pairings/{pairing_id}/activate"),
            ):
                status, headers, payload = self.request_json(method, path)
                self.assertEqual(status, 401, f"{method} {path}")
                self.assertEqual(payload, {"error": "Invalid device credential."}, path)
                self.assertEqual(
                    headers["WWW-Authenticate"],
                    'Bearer realm="Lightious", error="invalid_token"',
                )

                status, headers, payload = self.request_json(
                    method, path, headers={"Authorization": f"Bearer {poll_secret}"}
                )
                self.assertEqual(status, 401, f"{method} {path}")
                self.assertEqual(payload, {"error": "Invalid device credential."}, path)
                self.assertEqual(
                    headers["WWW-Authenticate"],
                    'Bearer realm="Lightious", error="invalid_token"',
                )

                status, headers, payload = self.request_json(
                    method, path, headers=self.headers
                )
                self.assertEqual(status, 401, f"{method} {path}")
                self.assertEqual(payload, {"error": "Invalid pairing credential."}, path)

        canonical_unknown = "0" * 32
        status, _, payload = self.request_json(
            "GET", f"/api/lightious/v1/pairings/{canonical_unknown}"
        )
        self.assertEqual(status, 401)
        self.assertEqual(payload, {"error": "Invalid pairing credential."})
        status, _, payload = self.request_json(
            "GET",
            f"/api/lightious/v1/pairings/{canonical_unknown}",
            headers={"Authorization": f"Bearer {poll_secret}"},
        )
        self.assertEqual(status, 404)
        self.assertEqual(payload, {"error": "Pairing not found."})
        status, _, payload = self.request_json(
            "POST",
            f"/api/lightious/v1/pairings/{canonical_unknown}/activate",
            headers={"Authorization": f"Bearer {poll_secret}"},
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload, {"error": "Pairing is not approved or has expired."})

    def test_response_never_contains_bearer_or_secrets(self) -> None:
        pairing_bearer = crypto.generate_device_bearer()
        status, _, payload = self.request_json(
            "POST",
            "/api/lightious/v1/pairings",
            body={
                "deviceLabel": "Device",
                "deviceBearerDigest": crypto.device_bearer_digest(pairing_bearer),
            },
        )
        self.assertEqual(status, 201)
        self.assertNotIn(pairing_bearer, str(payload))
        status, _, sync_payload = self.request_json(
            "GET", "/api/lightious/v1/sync", headers=self.headers
        )
        self.assertEqual(status, 200)
        self.assertNotIn(self.config.hmac_key, str(sync_payload))
        self.assertNotIn(self.bearer, str(sync_payload))


class RequestTimeoutTests(ServerTestCase):
    def setUp(self) -> None:
        from lighthaus.http_app import LighthausRequestHandler

        super().setUp()
        self._original_timeout = LighthausRequestHandler.timeout
        LighthausRequestHandler.timeout = 0.3
        self.addCleanup(setattr, LighthausRequestHandler, "timeout", self._original_timeout)

    def test_stalled_client_does_not_pin_worker_or_block_accept_loop(self) -> None:
        import time

        # Fill every worker slot with clients that connect and never send a
        # request line; the accept loop must reject the next connection
        # immediately instead of blocking for a worker slot.
        stalled = []
        try:
            for _ in range(self.server.max_threads):
                sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
                stalled.append(sock)
            # Poll until the pool is observably full: the first connection
            # that is closed with no response proves every slot is held.
            deadline = time.monotonic() + 5.0
            while True:
                self.assertLess(time.monotonic(), deadline)
                started = time.monotonic()
                with socket.create_connection(
                    ("127.0.0.1", self.port), timeout=5
                ) as extra:
                    extra.sendall(
                        b"GET /api/lightious/v1/feed HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                    )
                    extra.settimeout(5)
                    data = extra.recv(1024)
                self.assertLess(time.monotonic() - started, 2.0)
                if data == b"":
                    break
                time.sleep(0.05)
        finally:
            for sock in stalled:
                sock.close()

        # The handler socket timeout releases every pinned worker, so the
        # server serves requests again well before the default 15s.
        deadline = time.monotonic() + 5.0
        status = None
        while time.monotonic() < deadline:
            status, _, _ = self.request_json("GET", "/api/lightious/v1/feed")
            if status == 401:
                break
            time.sleep(0.05)
        self.assertEqual(status, 401)


class RequestFramingTests(ServerTestCase):
    """Raw-socket regression tests for HTTP/1.1 keep-alive body framing."""

    def setUp(self) -> None:
        super().setUp()
        self.profile_id = self.seed_profile("a" * 32, account_label="Lightious")
        self.bearer = crypto.generate_device_bearer()
        self.seed_device("d" * 32, self.profile_id, self.bearer)

    def raw_exchange(self, payload: bytes) -> bytes:
        chunks: list[bytes] = []
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(payload)
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            while True:
                try:
                    chunk = sock.recv(65536)
                except ConnectionResetError:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
        return b"".join(chunks)

    def test_get_with_body_is_consumed_and_connection_stays_synced(self) -> None:
        second = (
            "GET /api/lightious/v1/feed HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Bearer {self.bearer}\r\n"
            "\r\n"
        )
        first = (
            "GET /api/lightious/v1/feed HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Bearer {self.bearer}\r\n"
            "Content-Length: 4\r\n"
            "\r\n"
            "junk"
        )
        raw = self.raw_exchange((first + second).encode("ascii"))
        self.assertEqual(raw.count(b"HTTP/1.1 "), 2, raw)
        self.assertEqual(raw.count(b"403 Forbidden"), 2, raw)
        self.assertNotIn(b"501", raw)
        self.assertNotIn(b"Connection: close", raw)

    def test_oversized_post_is_rejected_closed_and_not_parsed_as_next_request(self) -> None:
        # Declare 70 KiB but send only a few bytes: the server must reject on
        # the declared length without waiting for or parsing the rest.
        request = (
            b"POST /api/lightious/v1/pairings HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 70000\r\n"
            b"\r\n"
            b"xxxx"
            b"GET /api/lightious/v1/feed HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"\r\n"
        )
        raw = self.raw_exchange(request)
        self.assertEqual(raw.count(b"HTTP/1.1 "), 1, raw)
        self.assertIn(b"400 Bad Request", raw)
        self.assertIn(b"Connection: close", raw)

    def test_malformed_content_length_rejected_and_connection_closed(self) -> None:
        cases = [
            b"Content-Length: -5\r\n",
            b"Content-Length: abc\r\n",
            b"Content-Length: 1\r\nContent-Length: 2\r\n",
            b"Content-Length: 1, 2\r\n",
            b"Content-Length: 1.5\r\n",
        ]
        for header in cases:
            request = (
                b"GET /api/lightious/v1/feed HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                + header
                + b"\r\n"
            )
            raw = self.raw_exchange(request)
            self.assertEqual(raw.count(b"HTTP/1.1 "), 1, (header, raw))
            self.assertIn(b"400 Bad Request", raw, (header, raw))
            self.assertIn(b"Connection: close", raw, (header, raw))
            self.assertNotIn(b"403 Forbidden", raw, (header, raw))

    def test_post_media_is_deny_404_without_bearer_check(self) -> None:
        request = (
            b"POST /api/lightious/v1/media HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Length: 0\r\n"
            b"\r\n"
        )
        raw = self.raw_exchange(request)
        self.assertEqual(raw.count(b"HTTP/1.1 "), 1, raw)
        self.assertIn(b"404", raw)
        self.assertIn(b"Not found.", raw)
        self.assertNotIn(b"Invalid device credential", raw)

    def test_chunked_transfer_encoding_rejected_and_connection_closed(self) -> None:
        request = (
            b"POST /api/lightious/v1/pairings HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"\r\n"
            b"5\r\nhello\r\n0\r\n\r\n"
            b"GET /api/lightious/v1/feed HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"\r\n"
        )
        raw = self.raw_exchange(request)
        self.assertEqual(raw.count(b"HTTP/1.1 "), 1, raw)
        self.assertIn(b"400 Bad Request", raw)
        self.assertIn(b"Connection: close", raw)

    def test_normal_post_body_is_read_exactly_and_keep_alive_continues(self) -> None:
        body = b'{"deviceLabel":"Phone","deviceBearerDigest":"' + b"a" * 64 + b'"}'
        first = (
            "POST /api/lightious/v1/pairings HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "\r\n"
        ).encode("ascii") + body
        second = (
            "GET /api/lightious/v1/feed HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Bearer {self.bearer}\r\n"
            "\r\n"
        ).encode("ascii")
        raw = self.raw_exchange(first + second)
        self.assertEqual(raw.count(b"HTTP/1.1 "), 2, raw)
        self.assertIn(b"201 Created", raw)
        self.assertIn(b"403 Forbidden", raw)
        self.assertNotIn(b"Connection: close", raw)


class HeadAccessClassificationTests(ServerTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.profile_id = self.seed_profile("a" * 32, account_label="Lightious")
        self.bearer = crypto.generate_device_bearer()
        self.seed_device("d" * 32, self.profile_id, self.bearer)

    def test_head_pairing_status_is_public_with_poll_secret(self) -> None:
        status, _, payload = self.request_json(
            "POST",
            "/api/lightious/v1/pairings",
            body={
                "deviceLabel": "Phone",
                "deviceBearerDigest": crypto.device_bearer_digest(
                    crypto.generate_device_bearer()
                ),
            },
        )
        self.assertEqual(status, 201)
        status, headers, raw = self.request(
            "HEAD",
            f"/api/lightious/v1/pairings/{payload['pairingId']}",
            headers={"Authorization": f"Bearer {payload['pollSecret']}"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"")
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertNotEqual(int(headers["Content-Length"]), 0)

    def test_head_media_uses_media_capability_path(self) -> None:
        status, headers, raw = self.request(
            "HEAD",
            "/api/lightious/v1/media",
            headers={"Authorization": f"Bearer {self.bearer}"},
        )
        self.assertEqual(status, 401)
        self.assertEqual(raw, b"")
        self.assertEqual(
            headers["WWW-Authenticate"],
            'Bearer realm="Lightious media", error="invalid_token"',
        )

    def test_head_fixed_discovery_route_requires_device_then_forbids(self) -> None:
        status, headers, raw = self.request("HEAD", "/api/lightious/v1/feed")
        self.assertEqual(status, 401)
        self.assertEqual(raw, b"")
        self.assertEqual(
            headers["WWW-Authenticate"],
            'Bearer realm="Lightious", error="invalid_token"',
        )
        status, _, raw = self.request(
            "HEAD",
            "/api/lightious/v1/feed",
            headers={"Authorization": f"Bearer {self.bearer}"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(raw, b"")


if __name__ == "__main__":
    unittest.main()
