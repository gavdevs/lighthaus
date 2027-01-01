"""Shared test helpers: temporary config, seeded DB and a live server."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import timedelta

from lighthaus.config import Config
from lighthaus.db import Database
from lighthaus.http_app import LighthausApp, LighthausHTTPServer
from lighthaus.passwords import hash_password
from lighthaus.store import LightiousStore
from lighthaus.timestamps import format_timestamp, utcnow

HMAC_KEY = "test-hmac-key-0123456789abcdef0123456789abcdef"
ADMIN_HASH = hash_password("correct horse battery staple", salt=b"\x01" * 16)


def make_config(state_dir: str, **overrides) -> Config:
    values = {
        "tubehaus_url": "http://127.0.0.1:3000",
        "state_dir": state_dir,
        "hmac_key": HMAC_KEY,
        "admin_password_hash": ADMIN_HASH,
        "account_label": "Lightious",
        "bind": "127.0.0.1",
        "port": 8096,
        "public_url": "https://lighthaus.example.test",
    }
    values.update(overrides)
    return Config(**values)


class ServerTestCase(unittest.TestCase):
    """Starts a real ThreadingHTTPServer on an ephemeral loopback port."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = make_config(self.tmp.name)
        self.database = Database(self.config.db_path)
        self.database.migrate()
        self.store = LightiousStore(self.database, self.config.hmac_key)
        self.app = LighthausApp(self.config, self.database)
        self.server = LighthausHTTPServer(("127.0.0.1", 0), self.app)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()
        self.addCleanup(self._shutdown)

    def _shutdown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def request(self, method: str, path: str, *, headers=None, body=None):
        data = body
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
        elif isinstance(body, str):
            data = body.encode("utf-8")
        request = urllib.request.Request(
            self.base_url + path, data=data, method=method, headers=headers or {}
        )
        if data is not None and "Content-Type" not in (headers or {}):
            request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                raw = response.read()
                return response.status, response.headers, raw
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read()
                return exc.code, exc.headers, raw
            finally:
                exc.close()

    def request_json(self, method: str, path: str, *, headers=None, body=None):
        status, response_headers, raw = self.request(
            method, path, headers=headers, body=body
        )
        payload = json.loads(raw.decode("utf-8")) if raw else None
        return status, response_headers, payload

    # --- seeding helpers --------------------------------------------------

    def seed_profile(self, profile_id: str = "a" * 32, **fields):
        now = utcnow()
        defaults = {
            "account_label": "gav@example.com",
            "mode": "focused",
            "channel_feed_limit": 3,
            "hide_watched": 1,
            "revision": 7,
            "created_at": format_timestamp(now - timedelta(days=10)),
            "updated_at": format_timestamp(now - timedelta(hours=1)),
        }
        defaults.update(fields)
        with self.database.write() as connection:
            connection.execute(
                """
                INSERT INTO lightious_profiles (
                  id, account_label, mode, channel_feed_limit, hide_watched,
                  revision, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    profile_id,
                    defaults["account_label"],
                    defaults["mode"],
                    defaults["channel_feed_limit"],
                    defaults["hide_watched"],
                    defaults["revision"],
                    defaults["created_at"],
                    defaults["updated_at"],
                ),
            )
        return profile_id

    def seed_device(self, device_id: str, profile_id: str, bearer: str, **fields):
        now = utcnow()
        defaults = {
            "label": "Light Phone III",
            "created_at": format_timestamp(now - timedelta(days=1)),
            "last_seen_at": None,
            "revoked_at": None,
        }
        defaults.update(fields)
        from lighthaus.crypto import device_bearer_digest

        with self.database.write() as connection:
            connection.execute(
                """
                INSERT INTO lightious_devices (
                  id, profile_id, bearer_digest, label, created_at, last_seen_at, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    device_id,
                    profile_id,
                    device_bearer_digest(bearer),
                    defaults["label"],
                    defaults["created_at"],
                    defaults["last_seen_at"],
                    defaults["revoked_at"],
                ),
            )
        return device_id

    def seed_item(self, item_id: str, profile_id: str, video_id: str, **fields):
        defaults = {
            "title": "Test Video",
            "author": "Test Author",
            "author_ucid": "UC_x5XG1OV2P6uZZ5FSM9Ttw",
            "length_seconds": 123,
            "thumbnail_url": None,
            "playback_policy": "listen_only",
            "library_visible": 1,
            "is_short": 0,
            "added_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z",
        }
        defaults.update(fields)
        with self.database.write() as connection:
            connection.execute(
                """
                INSERT INTO lightious_items (
                  id, profile_id, video_id, title, author, author_ucid,
                  length_seconds, thumbnail_url, playback_policy,
                  library_visible, is_short, added_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item_id,
                    profile_id,
                    video_id,
                    defaults["title"],
                    defaults["author"],
                    defaults["author_ucid"],
                    defaults["length_seconds"],
                    defaults["thumbnail_url"],
                    defaults["playback_policy"],
                    defaults["library_visible"],
                    defaults["is_short"],
                    defaults["added_at"],
                    defaults["updated_at"],
                ),
            )
        return item_id

    def seed_channel(self, channel_id: str, profile_id: str, ucid: str, **fields):
        defaults = {
            "title": "Test Channel",
            "thumbnail_url": None,
            "playback_policy": "watch_and_listen",
            "added_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z",
        }
        defaults.update(fields)
        with self.database.write() as connection:
            connection.execute(
                """
                INSERT INTO lightious_channels (
                  id, profile_id, ucid, title, thumbnail_url, playback_policy,
                  added_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    channel_id,
                    profile_id,
                    ucid,
                    defaults["title"],
                    defaults["thumbnail_url"],
                    defaults["playback_policy"],
                    defaults["added_at"],
                    defaults["updated_at"],
                ),
            )
        return channel_id

    def seed_playlist(self, playlist_id: str, profile_id: str, name: str, **fields):
        defaults = {
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z",
        }
        defaults.update(fields)
        with self.database.write() as connection:
            connection.execute(
                """
                INSERT INTO lightious_playlists (
                  id, profile_id, name, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    playlist_id,
                    profile_id,
                    name,
                    defaults["created_at"],
                    defaults["updated_at"],
                ),
            )
        return playlist_id

    def seed_playlist_item(self, playlist_id: str, item_id: str, position: int, **fields):
        defaults = {"added_at": "2026-12-01T00:00:00Z"}
        defaults.update(fields)
        with self.database.write() as connection:
            connection.execute(
                """
                INSERT INTO lightious_playlist_items (
                  playlist_id, item_id, position, added_at
                ) VALUES (?, ?, ?, ?)
                """,
                (playlist_id, item_id, position, defaults["added_at"]),
            )
