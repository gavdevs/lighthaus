import sqlite3
import tempfile
import unittest

from lighthaus.db import Database, list_migrations, migrate, open_connection

EXPECTED_TABLES = {
    "lightious_profiles",
    "lightious_devices",
    "lightious_pairings",
    "lightious_items",
    "lightious_channels",
    "lightious_playlists",
    "lightious_playlist_items",
}


class SchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = self.tmp.name + "/state/lighthaus.db"

    def test_migration_creates_seven_tables_and_is_idempotent(self) -> None:
        database = Database(self.path)
        applied = database.migrate()
        self.assertEqual(applied, [1])
        self.assertEqual(database.migrate(), [])
        with database.session() as connection:
            tables = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            self.assertTrue(EXPECTED_TABLES.issubset(tables))
            mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
            self.assertEqual(mode.lower(), "wal")
            versions = [
                row[0] for row in connection.execute("SELECT version FROM schema_migrations")
            ]
            self.assertEqual(versions, [1])

    def test_profile_column_ported_to_account_label(self) -> None:
        database = Database(self.path)
        database.migrate()
        with database.session() as connection:
            columns = {
                row[1]
                for row in connection.execute("PRAGMA table_info(lightious_profiles)")
            }
        self.assertIn("account_label", columns)
        self.assertNotIn("invidious_user_email", columns)

    def test_constraints_enforced(self) -> None:
        database = Database(self.path)
        database.migrate()
        now = "2026-12-01T00:00:00Z"
        profile_id = "p" + "1" * 31
        with database.session() as connection:
            connection.execute(
                "INSERT INTO lightious_profiles (id, account_label, created_at, updated_at) "
                "VALUES (?, 'gav', ?, ?)",
                (profile_id, now, now),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO lightious_profiles (id, account_label, mode, created_at, updated_at) "
                    "VALUES ('p2', 'x', 'explore', ?, ?)",
                    (now, now),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO lightious_profiles (id, account_label, channel_feed_limit, created_at, updated_at) "
                    "VALUES ('p3', 'y', 6, ?, ?)",
                    (now, now),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO lightious_items (id, profile_id, video_id, title, author, added_at, updated_at) "
                    "VALUES ('i1', ?, 'short', 't', 'a', ?, ?)",
                    (profile_id, now, now),
                )

    def test_foreign_keys_cascade(self) -> None:
        database = Database(self.path)
        database.migrate()
        now = "2026-12-01T00:00:00Z"
        profile_id = "p" + "1" * 31
        with database.write() as connection:
            connection.execute(
                "INSERT INTO lightious_profiles (id, account_label, created_at, updated_at) "
                "VALUES (?, 'gav', ?, ?)",
                (profile_id, now, now),
            )
            connection.execute(
                "INSERT INTO lightious_channels (id, profile_id, ucid, title, added_at, updated_at) "
                "VALUES (?, ?, 'UC_x5XG1OV2P6uZZ5FSM9Ttw', 'Chan', ?, ?)",
                ("c" + "1" * 31, profile_id, now, now),
            )
        with database.write() as connection:
            connection.execute("DELETE FROM lightious_profiles WHERE id = ?", (profile_id,))
            remaining = connection.execute(
                "SELECT COUNT(*) FROM lightious_channels"
            ).fetchone()[0]
        self.assertEqual(remaining, 0)

    def test_playlist_item_uniqueness(self) -> None:
        database = Database(self.path)
        database.migrate()
        now = "2026-12-01T00:00:00Z"
        profile_id = "p" + "2" * 31
        item_id = "i" + "2" * 31
        playlist_id = "l" + "2" * 31
        with database.write() as connection:
            connection.execute(
                "INSERT INTO lightious_profiles (id, account_label, created_at, updated_at) "
                "VALUES (?, 'gav', ?, ?)",
                (profile_id, now, now),
            )
            connection.execute(
                "INSERT INTO lightious_items (id, profile_id, video_id, title, author, added_at, updated_at) "
                "VALUES (?, ?, 'dQw4w9WgXcQ', 't', 'a', ?, ?)",
                (item_id, profile_id, now, now),
            )
            connection.execute(
                "INSERT INTO lightious_playlists (id, profile_id, name, created_at, updated_at) "
                "VALUES (?, ?, 'Mix', ?, ?)",
                (playlist_id, profile_id, now, now),
            )
            connection.execute(
                "INSERT INTO lightious_playlist_items (playlist_id, item_id, position, added_at) "
                "VALUES (?, ?, 0, ?)",
                (playlist_id, item_id, now),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO lightious_playlist_items (playlist_id, item_id, position, added_at) "
                    "VALUES (?, ?, 1, ?)",
                    (playlist_id, item_id, now),
                )

    def test_migration_listing_is_sorted(self) -> None:
        entries = list_migrations()
        self.assertEqual([version for version, _ in entries], sorted(v for v, _ in entries))


if __name__ == "__main__":
    unittest.main()
