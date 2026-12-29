import json
import unittest
from datetime import datetime, timezone

from lighthaus import crypto

from tests.helpers import ServerTestCase


class SyncTests(ServerTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.profile_id = self.seed_profile(
            "a" * 32,
            account_label="gav@example.com",
            mode="library",
            channel_feed_limit=4,
            hide_watched=0,
            revision=12,
        )
        self.bearer = crypto.generate_device_bearer()
        self.device_id = self.seed_device("d" * 32, self.profile_id, self.bearer)
        self.headers = {"Authorization": f"Bearer {self.bearer}"}

        # Visible library items, ordered by added_at DESC then id ASC.
        self.seed_item(
            "i" + "1" * 31,
            self.profile_id,
            "dQw4w9WgXcQ",
            title="Later Video",
            author="Chan One",
            author_ucid="UC_x5XG1OV2P6uZZ5FSM9Ttw",
            length_seconds=212,
            thumbnail_url=None,
            playback_policy="watch_and_listen",
            added_at="2026-12-10T00:00:00Z",
            updated_at="2026-12-10T00:00:00Z",
        )
        self.seed_item(
            "i" + "2" * 31,
            self.profile_id,
            "aaaaaaaaaaa",
            title="Earlier Video",
            author="Chan Two",
            author_ucid=None,
            length_seconds=0,
            thumbnail_url="https://thumbs.example.test/a.jpg",
            playback_policy="listen_only",
            added_at="2026-12-09T00:00:00Z",
            updated_at="2026-12-09T00:00:00Z",
        )
        # Hidden playlist-only item: not in top-level items, appears in playlist.
        self.seed_item(
            "i" + "3" * 31,
            self.profile_id,
            "bbbbbbbbbbb",
            title="Playlist Only",
            author="Chan One",
            author_ucid="UC_x5XG1OV2P6uZZ5FSM9Ttw",
            length_seconds=60,
            thumbnail_url=None,
            playback_policy="listen_only",
            library_visible=0,
            added_at="2026-12-08T00:00:00Z",
            updated_at="2026-12-08T00:00:00Z",
        )
        # Quarantined Short: never in lists, only in blockedVideoIds.
        self.seed_item(
            "i" + "4" * 31,
            self.profile_id,
            "ccccccccccc",
            title="Quarantined Short",
            author="Chan One",
            author_ucid="UC_x5XG1OV2P6uZZ5FSM9Ttw",
            length_seconds=30,
            playback_policy="watch_and_listen",
            is_short=1,
            added_at="2026-12-11T00:00:00Z",
            updated_at="2026-12-11T00:00:00Z",
        )
        # Short hidden item in a playlist is filtered from playlist items too.
        self.seed_item(
            "i" + "5" * 31,
            self.profile_id,
            "ddddddddddd",
            title="Short In Playlist",
            author="Chan One",
            length_seconds=25,
            is_short=1,
            added_at="2026-12-07T00:00:00Z",
            updated_at="2026-12-07T00:00:00Z",
        )
        # Another profile's rows must never leak into this sync.
        other_profile = "b" * 32
        self.seed_profile(other_profile, account_label="other@example.com")
        self.seed_item(
            "i" + "9" * 31,
            other_profile,
            "zzzzzzzzzzz",
            title="Other Profile",
            author="Other",
            added_at="2026-12-12T00:00:00Z",
        )

        self.seed_channel(
            "c" + "1" * 31,
            self.profile_id,
            "UC_x5XG1OV2P6uZZ5FSM9Ttw",
            title="Chan One",
            thumbnail_url="https://thumbs.example.test/chan.jpg",
            playback_policy="watch_and_listen",
            added_at="2026-12-05T00:00:00Z",
        )
        self.seed_channel(
            "c" + "2" * 31,
            self.profile_id,
            "UC_9MVJ1OV2P6uZZ5FSM9Ttw",
            title="Chan Two",
            thumbnail_url=None,
            playback_policy="listen_only",
            added_at="2026-12-04T00:00:00Z",
        )
        self.seed_playlist(
            "l" + "1" * 31,
            self.profile_id,
            "Road Trip",
            created_at="2026-12-03T00:00:00Z",
        )
        self.seed_playlist(
            "l" + "2" * 31,
            self.profile_id,
            "Empty",
            created_at="2026-12-02T00:00:00Z",
        )
        self.seed_playlist_item("l" + "1" * 31, "i" + "3" * 31, 0)
        self.seed_playlist_item("l" + "1" * 31, "i" + "1" * 31, 1)
        self.seed_playlist_item("l" + "1" * 31, "i" + "5" * 31, 2)

    def test_sync_golden_json(self) -> None:
        status, headers, payload = self.request_json(
            "GET", "/api/lightious/v1/sync", headers=self.headers
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertEqual(headers["Cache-Control"], "no-store")

        item_1 = {
            "id": "i" + "1" * 31,
            "videoId": "dQw4w9WgXcQ",
            "title": "Later Video",
            "author": "Chan One",
            "authorId": "UC_x5XG1OV2P6uZZ5FSM9Ttw",
            "lengthSeconds": 212,
            "thumbnailUrl": None,
            "playbackPolicy": "watch_and_listen",
        }
        item_2 = {
            "id": "i" + "2" * 31,
            "videoId": "aaaaaaaaaaa",
            "title": "Earlier Video",
            "author": "Chan Two",
            "authorId": None,
            "lengthSeconds": 0,
            "thumbnailUrl": "https://thumbs.example.test/a.jpg",
            "playbackPolicy": "listen_only",
        }
        item_3 = {
            "id": "i" + "3" * 31,
            "videoId": "bbbbbbbbbbb",
            "title": "Playlist Only",
            "author": "Chan One",
            "authorId": "UC_x5XG1OV2P6uZZ5FSM9Ttw",
            "lengthSeconds": 60,
            "thumbnailUrl": None,
            "playbackPolicy": "listen_only",
        }
        expected = {
            "deviceId": self.device_id,
            "account": "ga…@example.com",
            "revision": 12,
            "mode": "library",
            "channelFeedLimit": 4,
            "hideWatched": False,
            "blockedVideoIds": ["ccccccccccc", "ddddddddddd"],
            "items": [item_1, item_2],
            "channels": [
                {
                    "id": "c" + "1" * 31,
                    "channelId": "UC_x5XG1OV2P6uZZ5FSM9Ttw",
                    "name": "Chan One",
                    "thumbnailUrl": "https://thumbs.example.test/chan.jpg",
                    "playbackPolicy": "watch_and_listen",
                },
                {
                    "id": "c" + "2" * 31,
                    "channelId": "UC_9MVJ1OV2P6uZZ5FSM9Ttw",
                    "name": "Chan Two",
                    "thumbnailUrl": None,
                    "playbackPolicy": "listen_only",
                },
            ],
            "playlists": [
                {
                    "id": "l" + "1" * 31,
                    "name": "Road Trip",
                    "items": [item_3, item_1],
                },
                {
                    "id": "l" + "2" * 31,
                    "name": "Empty",
                    "items": [],
                },
            ],
        }
        self.assertEqual(payload, expected)
        self.assertEqual(
            list(payload),
            [
                "deviceId",
                "account",
                "revision",
                "mode",
                "channelFeedLimit",
                "hideWatched",
                "blockedVideoIds",
                "items",
                "channels",
                "playlists",
            ],
        )
        # Compare as exact serialized text too (stable key order, compact form).
        _, _, raw = self.request("GET", "/api/lightious/v1/sync", headers=self.headers)
        self.assertEqual(raw.decode("utf-8"), json.dumps(expected, separators=(",", ":")))

    def test_sync_updates_last_seen(self) -> None:
        with self.database.session() as connection:
            before = connection.execute(
                "SELECT last_seen_at FROM lightious_devices WHERE id = ?", (self.device_id,)
            ).fetchone()["last_seen_at"]
        self.assertIsNone(before)
        status, _, _ = self.request_json(
            "GET", "/api/lightious/v1/sync", headers=self.headers
        )
        self.assertEqual(status, 200)
        with self.database.session() as connection:
            after = connection.execute(
                "SELECT last_seen_at FROM lightious_devices WHERE id = ?", (self.device_id,)
            ).fetchone()["last_seen_at"]
        self.assertRegex(after, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_sync_auth_failures(self) -> None:
        bad_headers = [
            {},
            {"Authorization": "Bearer"},
            {"Authorization": "Bearer "},
            {"Authorization": "Basic abc"},
            {"Authorization": f"Bearer {crypto.generate_poll_secret()}"},
            {"Authorization": f"Bearer {crypto.generate_device_bearer()}"},
            {"Authorization": f"Bearer {self.bearer} "},
        ]
        for headers in bad_headers:
            status, response_headers, payload = self.request_json(
                "GET", "/api/lightious/v1/sync", headers=headers
            )
            self.assertEqual(status, 401, headers)
            self.assertEqual(payload, {"error": "Invalid device credential."}, headers)
            self.assertEqual(
                response_headers["WWW-Authenticate"],
                'Bearer realm="Lightious", error="invalid_token"',
            )
            self.assertEqual(response_headers["Cache-Control"], "no-store")

    def test_sync_rejects_revoked_device(self) -> None:
        self.store.revoke_device(self.device_id, datetime(2026, 12, 1, tzinfo=timezone.utc))
        status, _, payload = self.request_json(
            "GET", "/api/lightious/v1/sync", headers=self.headers
        )
        self.assertEqual(status, 401)
        self.assertEqual(payload, {"error": "Invalid device credential."})

    def test_sync_rejects_revoked_device_for_other_routes(self) -> None:
        with self.database.write() as connection:
            connection.execute(
                "UPDATE lightious_devices SET revoked_at = '2026-12-01T00:00:00Z' WHERE id = ?",
                (self.device_id,),
            )
        for path in (
            "/api/lightious/v1/feed",
            "/api/lightious/v1/history",
            "/api/lightious/v1/popular",
            "/api/lightious/v1/search",
            "/api/lightious/v1/channel-feed",
        ):
            status, _, payload = self.request_json("GET", path, headers=self.headers)
            self.assertEqual(status, 401, path)
            self.assertEqual(payload, {"error": "Invalid device credential."}, path)

    def test_sync_account_label_without_email_is_not_masked(self) -> None:
        with self.database.write() as connection:
            connection.execute(
                "UPDATE lightious_profiles SET account_label = 'Lightious' WHERE id = ?",
                (self.profile_id,),
            )
        status, _, payload = self.request_json(
            "GET", "/api/lightious/v1/sync", headers=self.headers
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["account"], "Lightious")

    def test_sync_empty_profile_payload(self) -> None:
        empty_profile = "e" * 32
        self.seed_profile(empty_profile, account_label="Empty")
        bearer = crypto.generate_device_bearer()
        device_id = self.seed_device("f" * 32, empty_profile, bearer)
        status, _, payload = self.request_json(
            "GET",
            "/api/lightious/v1/sync",
            headers={"Authorization": f"Bearer {bearer}"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            payload,
            {
                "deviceId": device_id,
                "account": "Empty",
                "revision": 7,
                "mode": "focused",
                "channelFeedLimit": 3,
                "hideWatched": True,
                "blockedVideoIds": [],
                "items": [],
                "channels": [],
                "playlists": [],
            },
        )

    def test_sync_quarantines_short_and_hidden_items_from_policy(self) -> None:
        # A quarantined Short row never grants playback on its own.
        self.assertIsNone(
            self.store.playback_policy_for(self.profile_id, "ccccccccccc", None)
        )
        # Ported old SQL: exact-item lookup skips is_short rows and falls back
        # to the whole-channel default when the author channel is granted.
        self.assertEqual(
            self.store.playback_policy_for(self.profile_id, "ccccccccccc", "UC_x5XG1OV2P6uZZ5FSM9Ttw"),
            "watch_and_listen",
        )
        # Playlist-only item grants playback.
        self.assertEqual(
            self.store.playback_policy_for(self.profile_id, "bbbbbbbbbbb", None),
            "listen_only",
        )
        # Exact item policy overrides channel default.
        self.assertEqual(
            self.store.playback_policy_for(self.profile_id, "dQw4w9WgXcQ", "UC_x5XG1OV2P6uZZ5FSM9Ttw"),
            "watch_and_listen",
        )
        # Channel default applies to unlisted video on saved channel.
        self.assertEqual(
            self.store.playback_policy_for(self.profile_id, "eeeeeeeeeee", "UC_9MVJ1OV2P6uZZ5FSM9Ttw"),
            "listen_only",
        )
        # No grant at all.
        self.assertIsNone(
            self.store.playback_policy_for(self.profile_id, "eeeeeeeeeee", None)
        )


if __name__ == "__main__":
    unittest.main()
