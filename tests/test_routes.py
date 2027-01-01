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

        status, headers, payload = self.request_json("GET", "/api/lightious/v1/media")
        self.assertEqual(status, 401)
        self.assertEqual(payload, {"error": "Invalid or expired media capability."})
        self.assertEqual(
            headers["WWW-Authenticate"],
            'Bearer realm="Lightious media", error="invalid_token"',
        )

    def test_unknown_routes_and_methods_404(self) -> None:
        cases = [
            ("GET", "/"),
            ("GET", "/lightious"),
            ("GET", "/api/lightious/v1"),
            ("GET", "/api/lightious/v1/future-endpoint"),
            ("GET", "/api/lightious/v1/pairings"),
            ("GET", "/api/lightious/v1/pairings/" + "a" * 32 + "/activate"),
            ("DELETE", "/api/lightious/v1/sync"),
            ("POST", "/api/lightious/v1/sync"),
            ("GET", "/api/v1/search?q=x"),
        ]
        for method, path in cases:
            status, _, payload = self.request_json(method, path, headers=self.headers)
            self.assertEqual(status, 404, f"{method} {path}")
            self.assertEqual(payload, {"error": "Not found."}, f"{method} {path}")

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


if __name__ == "__main__":
    unittest.main()
