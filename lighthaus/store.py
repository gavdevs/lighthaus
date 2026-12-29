"""Lightious data access layer over SQLite."""

from __future__ import annotations

import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta

from . import crypto
from .db import Database
from .timestamps import format_timestamp, parse_timestamp, utcnow

MAX_PAIRING_FAILED_ATTEMPTS = 5

ITEM_COLUMNS = (
    "id, profile_id, video_id, title, author, author_ucid, length_seconds, "
    "thumbnail_url, playback_policy, library_visible, is_short, added_at, updated_at"
)


@dataclass(frozen=True)
class Profile:
    id: str
    account_label: str
    mode: str
    channel_feed_limit: int
    hide_watched: bool
    revision: int
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class Device:
    id: str
    profile_id: str
    label: str
    account_label: str
    created_at: str
    last_seen_at: str | None
    revoked_at: str | None


@dataclass(frozen=True)
class PairingStatus:
    id: str
    state: str
    device_label: str
    expires_at: str
    claimed_account_label: str | None


@dataclass(frozen=True)
class Item:
    id: str
    profile_id: str
    video_id: str
    title: str
    author: str
    author_ucid: str | None
    length_seconds: int
    thumbnail_url: str | None
    playback_policy: str
    library_visible: bool
    is_short: bool
    added_at: str
    updated_at: str


@dataclass(frozen=True)
class Channel:
    id: str
    profile_id: str
    ucid: str
    title: str
    thumbnail_url: str | None
    playback_policy: str
    added_at: str
    updated_at: str


@dataclass(frozen=True)
class Playlist:
    id: str
    profile_id: str
    name: str
    created_at: str
    updated_at: str


def _profile_from_row(row: sqlite3.Row) -> Profile:
    return Profile(
        id=row["id"],
        account_label=row["account_label"],
        mode=row["mode"],
        channel_feed_limit=row["channel_feed_limit"],
        hide_watched=bool(row["hide_watched"]),
        revision=row["revision"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _item_from_row(row: sqlite3.Row) -> Item:
    return Item(
        id=row["id"],
        profile_id=row["profile_id"],
        video_id=row["video_id"],
        title=row["title"],
        author=row["author"],
        author_ucid=row["author_ucid"],
        length_seconds=row["length_seconds"],
        thumbnail_url=row["thumbnail_url"],
        playback_policy=row["playback_policy"],
        library_visible=bool(row["library_visible"]),
        is_short=bool(row["is_short"]),
        added_at=row["added_at"],
        updated_at=row["updated_at"],
    )


def _channel_from_row(row: sqlite3.Row) -> Channel:
    return Channel(
        id=row["id"],
        profile_id=row["profile_id"],
        ucid=row["ucid"],
        title=row["title"],
        thumbnail_url=row["thumbnail_url"],
        playback_policy=row["playback_policy"],
        added_at=row["added_at"],
        updated_at=row["updated_at"],
    )


def _playlist_from_row(row: sqlite3.Row) -> Playlist:
    return Playlist(
        id=row["id"],
        profile_id=row["profile_id"],
        name=row["name"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _device_from_joined_row(row: sqlite3.Row) -> Device:
    return Device(
        id=row["id"],
        profile_id=row["profile_id"],
        label=row["label"],
        account_label=row["account_label"],
        created_at=row["created_at"],
        last_seen_at=row["last_seen_at"],
        revoked_at=row["revoked_at"],
    )


class LightiousStore:
    def __init__(self, database: Database, hmac_key: str) -> None:
        self.database = database
        self.hmac_key = hmac_key

    # --- profiles ---------------------------------------------------------

    def ensure_profile(self, account_label: str, proposed_id: str, now: datetime) -> Profile:
        timestamp = format_timestamp(now)
        with self.database.write() as connection:
            connection.execute(
                """
                INSERT INTO lightious_profiles (
                  id, account_label, created_at, updated_at
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT (account_label) DO UPDATE
                  SET account_label = excluded.account_label
                """,
                (proposed_id, account_label, timestamp, timestamp),
            )
            return self.profile_for_account(account_label, connection=connection)

    def profile_for_account(
        self, account_label: str, *, connection: sqlite3.Connection | None = None
    ) -> Profile | None:
        query = (
            "SELECT id, account_label, mode, channel_feed_limit, hide_watched, "
            "revision, created_at, updated_at FROM lightious_profiles "
            "WHERE account_label = ?"
        )
        if connection is not None:
            row = connection.execute(query, (account_label,)).fetchone()
        else:
            with self.database.session() as conn:
                row = conn.execute(query, (account_label,)).fetchone()
        return _profile_from_row(row) if row is not None else None

    def profile_for_id(
        self, profile_id: str, *, connection: sqlite3.Connection | None = None
    ) -> Profile | None:
        query = (
            "SELECT id, account_label, mode, channel_feed_limit, hide_watched, "
            "revision, created_at, updated_at FROM lightious_profiles WHERE id = ?"
        )
        if connection is not None:
            row = connection.execute(query, (profile_id,)).fetchone()
        else:
            with self.database.session() as conn:
                row = conn.execute(query, (profile_id,)).fetchone()
        return _profile_from_row(row) if row is not None else None

    # --- pairings ---------------------------------------------------------

    def delete_expired_pairings(self, now: datetime) -> None:
        timestamp = format_timestamp(now)
        with self.database.write() as connection:
            connection.execute(
                """
                DELETE FROM lightious_pairings
                WHERE expires_at <= ?
                  AND state IN ('created', 'claimed', 'rejected')
                """,
                (timestamp,),
            )

    def insert_pairing(
        self,
        pairing_id: str,
        user_code_digest: str,
        poll_secret_digest: str,
        device_bearer_digest: str,
        device_label: str,
        created_at: datetime,
        expires_at: datetime,
    ) -> None:
        with self.database.write() as connection:
            connection.execute(
                """
                INSERT INTO lightious_pairings (
                  id, user_code_digest, poll_secret_digest, device_bearer_digest,
                  device_label, state, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, 'created', ?, ?)
                """,
                (
                    pairing_id,
                    user_code_digest,
                    poll_secret_digest,
                    device_bearer_digest,
                    device_label,
                    format_timestamp(expires_at),
                    format_timestamp(created_at),
                ),
            )

    def create_pairing(
        self,
        device_label: str,
        device_bearer_digest: str,
        *,
        now: datetime | None = None,
        ttl_minutes: int = 10,
    ) -> tuple[str, str, str, datetime]:
        """Create a pending pairing, returning (pairing_id, user_code, poll_secret, expires_at)."""

        moment = utcnow() if now is None else now
        self.delete_expired_pairings(moment)
        user_code = crypto.generate_user_code()
        poll_secret = crypto.generate_poll_secret()
        user_code_digest = crypto.user_code_digest(self.hmac_key, user_code)
        poll_secret_digest = crypto.poll_secret_digest(self.hmac_key, poll_secret)
        assert user_code_digest is not None
        assert poll_secret_digest is not None
        pairing_id = secrets.token_hex(16)
        expires_at = moment + timedelta(minutes=ttl_minutes)
        self.insert_pairing(
            pairing_id,
            user_code_digest,
            poll_secret_digest,
            device_bearer_digest,
            device_label,
            moment,
            expires_at,
        )
        return pairing_id, user_code, poll_secret, expires_at

    def pairing_for_user_code(
        self, user_code_digest: str, now: datetime
    ) -> PairingStatus | None:
        timestamp = format_timestamp(now)
        with self.database.session() as connection:
            row = connection.execute(
                """
                SELECT id, state, device_label, expires_at, NULL AS account_label
                FROM lightious_pairings
                WHERE user_code_digest = ?
                  AND state = 'created'
                  AND expires_at > ?
                """,
                (user_code_digest, timestamp),
            ).fetchone()
        if row is None:
            return None
        return PairingStatus(
            id=row["id"],
            state=row["state"],
            device_label=row["device_label"],
            expires_at=row["expires_at"],
            claimed_account_label=row["account_label"],
        )

    def claim_pairing(
        self,
        user_code_digest: str,
        account_label: str,
        proposed_profile_id: str,
        claimed_at: datetime,
    ) -> PairingStatus | None:
        """Approve a pending pairing for an operator account (used by the companion)."""

        timestamp = format_timestamp(claimed_at)
        with self.database.write() as connection:
            pending = connection.execute(
                """
                SELECT id, device_label, expires_at
                FROM lightious_pairings
                WHERE user_code_digest = ?
                  AND state = 'created'
                  AND expires_at > ?
                """,
                (user_code_digest, timestamp),
            ).fetchone()
            if pending is None:
                return None
            connection.execute(
                """
                INSERT INTO lightious_profiles (id, account_label, created_at, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT (account_label) DO UPDATE
                  SET account_label = excluded.account_label
                """,
                (proposed_profile_id, account_label, timestamp, timestamp),
            )
            profile_row = connection.execute(
                "SELECT id FROM lightious_profiles WHERE account_label = ?",
                (account_label,),
            ).fetchone()
            connection.execute(
                """
                UPDATE lightious_pairings
                SET state = 'claimed', claimed_profile_id = ?, claimed_at = ?
                WHERE id = ? AND state = 'created'
                """,
                (profile_row["id"], timestamp, pending["id"]),
            )
            return PairingStatus(
                id=pending["id"],
                state="claimed",
                device_label=pending["device_label"],
                expires_at=pending["expires_at"],
                claimed_account_label=account_label,
            )

    def _record_pairing_failure(
        self, connection: sqlite3.Connection, pairing_id: str
    ) -> None:
        connection.execute(
            """
            UPDATE lightious_pairings
            SET failed_attempts = failed_attempts + 1
            WHERE id = ? AND state IN ('created', 'claimed')
            """,
            (pairing_id,),
        )
        connection.execute(
            """
            UPDATE lightious_pairings
            SET state = 'rejected'
            WHERE id = ?
              AND failed_attempts >= ?
              AND state IN ('created', 'claimed')
            """,
            (pairing_id, MAX_PAIRING_FAILED_ATTEMPTS),
        )

    def pairing_status(self, pairing_id: str, poll_secret_digest: str) -> PairingStatus | None:
        select = """
            SELECT
              pairing.id AS id,
              pairing.state AS state,
              pairing.device_label AS device_label,
              pairing.expires_at AS expires_at,
              pairing.poll_secret_digest AS poll_secret_digest,
              profile.account_label AS claimed_account_label
            FROM lightious_pairings AS pairing
            LEFT JOIN lightious_profiles AS profile
              ON profile.id = pairing.claimed_profile_id
            WHERE pairing.id = ?
        """
        with self.database.session() as connection:
            row = connection.execute(select, (pairing_id,)).fetchone()
        if row is None:
            return None
        if not crypto.constant_time_compare(row["poll_secret_digest"], poll_secret_digest):
            with self.database.write() as connection:
                self._record_pairing_failure(connection, pairing_id)
            return None
        return PairingStatus(
            id=row["id"],
            state=row["state"],
            device_label=row["device_label"],
            expires_at=row["expires_at"],
            claimed_account_label=row["claimed_account_label"],
        )

    def activate_pairing(
        self,
        pairing_id: str,
        poll_secret_digest: str,
        device_id: str,
        activated_at: datetime,
    ) -> Device | None:
        timestamp = format_timestamp(activated_at)
        with self.database.write() as connection:
            row = connection.execute(
                """
                SELECT id, state, poll_secret_digest, claimed_profile_id,
                       device_bearer_digest, device_label, expires_at
                FROM lightious_pairings
                WHERE id = ?
                """,
                (pairing_id,),
            ).fetchone()
            if row is None:
                return None
            if not crypto.constant_time_compare(row["poll_secret_digest"], poll_secret_digest):
                self._record_pairing_failure(connection, pairing_id)
                return None

            if row["state"] == "consumed":
                return self._device_by_bearer_digest(connection, row["device_bearer_digest"])

            if row["state"] != "claimed" or parse_timestamp(row["expires_at"]) <= activated_at:
                return None
            if row["claimed_profile_id"] is None:
                return None

            connection.execute(
                "UPDATE lightious_pairings SET state = 'consumed' WHERE id = ?",
                (pairing_id,),
            )
            connection.execute(
                """
                INSERT INTO lightious_devices (
                  id, profile_id, bearer_digest, label, created_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT (bearer_digest) DO NOTHING
                """,
                (
                    device_id,
                    row["claimed_profile_id"],
                    row["device_bearer_digest"],
                    row["device_label"],
                    timestamp,
                ),
            )
            return self._device_by_bearer_digest(connection, row["device_bearer_digest"])

    def _device_by_bearer_digest(
        self, connection: sqlite3.Connection, bearer_digest: str
    ) -> Device | None:
        row = connection.execute(
            """
            SELECT
              device.id AS id,
              device.profile_id AS profile_id,
              device.label AS label,
              profile.account_label AS account_label,
              device.created_at AS created_at,
              device.last_seen_at AS last_seen_at,
              device.revoked_at AS revoked_at
            FROM lightious_devices AS device
            JOIN lightious_profiles AS profile ON profile.id = device.profile_id
            WHERE device.bearer_digest = ?
            """,
            (bearer_digest,),
        ).fetchone()
        return _device_from_joined_row(row) if row is not None else None

    # --- devices ----------------------------------------------------------

    def active_device(self, bearer_digest: str) -> Device | None:
        with self.database.session() as connection:
            row = connection.execute(
                """
                SELECT
                  device.id AS id,
                  device.profile_id AS profile_id,
                  device.label AS label,
                  profile.account_label AS account_label,
                  device.created_at AS created_at,
                  device.last_seen_at AS last_seen_at,
                  device.revoked_at AS revoked_at
                FROM lightious_devices AS device
                JOIN lightious_profiles AS profile ON profile.id = device.profile_id
                WHERE device.bearer_digest = ?
                  AND device.revoked_at IS NULL
                """,
                (bearer_digest,),
            ).fetchone()
        return _device_from_joined_row(row) if row is not None else None

    def active_device_by_id(self, device_id: str) -> Device | None:
        with self.database.session() as connection:
            row = connection.execute(
                """
                SELECT
                  device.id AS id,
                  device.profile_id AS profile_id,
                  device.label AS label,
                  profile.account_label AS account_label,
                  device.created_at AS created_at,
                  device.last_seen_at AS last_seen_at,
                  device.revoked_at AS revoked_at
                FROM lightious_devices AS device
                JOIN lightious_profiles AS profile ON profile.id = device.profile_id
                WHERE device.id = ? AND device.revoked_at IS NULL
                """,
                (device_id,),
            ).fetchone()
        return _device_from_joined_row(row) if row is not None else None

    def touch_device(self, device_id: str, seen_at: datetime) -> None:
        with self.database.write() as connection:
            connection.execute(
                """
                UPDATE lightious_devices
                SET last_seen_at = ?
                WHERE id = ? AND revoked_at IS NULL
                """,
                (format_timestamp(seen_at), device_id),
            )

    def revoke_device(self, device_id: str, revoked_at: datetime) -> bool:
        with self.database.write() as connection:
            cursor = connection.execute(
                """
                UPDATE lightious_devices
                SET revoked_at = ?
                WHERE id = ? AND revoked_at IS NULL
                """,
                (format_timestamp(revoked_at), device_id),
            )
            return cursor.rowcount == 1

    # --- sync queries -----------------------------------------------------

    def visible_items_for_profile(self, profile_id: str) -> list[Item]:
        with self.database.session() as connection:
            rows = connection.execute(
                f"""
                SELECT {ITEM_COLUMNS}
                FROM lightious_items
                WHERE profile_id = ? AND library_visible = 1 AND is_short = 0
                ORDER BY added_at DESC, id ASC
                """,
                (profile_id,),
            ).fetchall()
        return [_item_from_row(row) for row in rows]

    def channels_for_profile(self, profile_id: str) -> list[Channel]:
        with self.database.session() as connection:
            rows = connection.execute(
                """
                SELECT id, profile_id, ucid, title, thumbnail_url, playback_policy,
                       added_at, updated_at
                FROM lightious_channels
                WHERE profile_id = ?
                ORDER BY added_at DESC, id ASC
                """,
                (profile_id,),
            ).fetchall()
        return [_channel_from_row(row) for row in rows]

    def playlists_for_profile(self, profile_id: str) -> list[Playlist]:
        with self.database.session() as connection:
            rows = connection.execute(
                """
                SELECT id, profile_id, name, created_at, updated_at
                FROM lightious_playlists
                WHERE profile_id = ?
                ORDER BY created_at DESC, id ASC
                """,
                (profile_id,),
            ).fetchall()
        return [_playlist_from_row(row) for row in rows]

    def items_for_playlist(self, playlist_id: str, profile_id: str) -> list[Item]:
        with self.database.session() as connection:
            rows = connection.execute(
                f"""
                SELECT
                  item.id AS id,
                  item.profile_id AS profile_id,
                  item.video_id AS video_id,
                  item.title AS title,
                  item.author AS author,
                  item.author_ucid AS author_ucid,
                  item.length_seconds AS length_seconds,
                  item.thumbnail_url AS thumbnail_url,
                  item.playback_policy AS playback_policy,
                  item.library_visible AS library_visible,
                  item.is_short AS is_short,
                  item.added_at AS added_at,
                  item.updated_at AS updated_at
                FROM lightious_playlist_items AS membership
                JOIN lightious_playlists AS playlist
                  ON playlist.id = membership.playlist_id
                  AND playlist.profile_id = ?
                JOIN lightious_items AS item
                  ON item.id = membership.item_id
                  AND item.profile_id = playlist.profile_id
                WHERE membership.playlist_id = ?
                  AND item.is_short = 0
                ORDER BY membership.position ASC, item.id ASC
                """,
                (profile_id, playlist_id),
            ).fetchall()
        return [_item_from_row(row) for row in rows]

    def blocked_video_ids_for_profile(self, profile_id: str) -> list[str]:
        with self.database.session() as connection:
            rows = connection.execute(
                """
                SELECT DISTINCT video_id
                FROM lightious_items
                WHERE profile_id = ? AND is_short = 1
                ORDER BY video_id ASC
                """,
                (profile_id,),
            ).fetchall()
        return [row["video_id"] for row in rows]

    def playback_policy_for(
        self, profile_id: str, video_id: str, author_ucid: str | None
    ) -> str | None:
        with self.database.session() as connection:
            row = connection.execute(
                """
                SELECT COALESCE(
                  (
                    SELECT item.playback_policy
                    FROM lightious_items AS item
                    WHERE item.profile_id = ?
                      AND item.video_id = ?
                      AND item.is_short = 0
                      AND (
                        item.library_visible = 1
                        OR EXISTS (
                          SELECT 1
                          FROM lightious_playlist_items AS membership
                          WHERE membership.item_id = item.id
                        )
                      )
                    LIMIT 1
                  ),
                  (
                    SELECT playback_policy
                    FROM lightious_channels
                    WHERE profile_id = ? AND ucid = ?
                    LIMIT 1
                  )
                ) AS playback_policy
                """,
                (profile_id, video_id, profile_id, author_ucid),
            ).fetchone()
        return row["playback_policy"] if row is not None else None

    # --- sync payload -----------------------------------------------------

    def build_sync_payload(self, device: Device) -> dict | None:
        with self.database.write() as connection:
            profile_row = connection.execute(
                "SELECT id, account_label, mode, channel_feed_limit, hide_watched, "
                "revision, created_at, updated_at FROM lightious_profiles WHERE id = ?",
                (device.profile_id,),
            ).fetchone()
            if profile_row is None:
                return None
            profile = _profile_from_row(profile_row)
            item_rows = connection.execute(
                f"""
                SELECT {ITEM_COLUMNS}
                FROM lightious_items
                WHERE profile_id = ? AND library_visible = 1 AND is_short = 0
                ORDER BY added_at DESC, id ASC
                """,
                (profile.id,),
            ).fetchall()
            channel_rows = connection.execute(
                """
                SELECT id, profile_id, ucid, title, thumbnail_url, playback_policy,
                       added_at, updated_at
                FROM lightious_channels
                WHERE profile_id = ?
                ORDER BY added_at DESC, id ASC
                """,
                (profile.id,),
            ).fetchall()
            playlist_rows = connection.execute(
                """
                SELECT id, profile_id, name, created_at, updated_at
                FROM lightious_playlists
                WHERE profile_id = ?
                ORDER BY created_at DESC, id ASC
                """,
                (profile.id,),
            ).fetchall()
            blocked_rows = connection.execute(
                """
                SELECT DISTINCT video_id
                FROM lightious_items
                WHERE profile_id = ? AND is_short = 1
                ORDER BY video_id ASC
                """,
                (profile.id,),
            ).fetchall()
            playlists = []
            for playlist_row in playlist_rows:
                playlist = _playlist_from_row(playlist_row)
                playlist_item_rows = connection.execute(
                    f"""
                    SELECT
                      item.id AS id,
                      item.profile_id AS profile_id,
                      item.video_id AS video_id,
                      item.title AS title,
                      item.author AS author,
                      item.author_ucid AS author_ucid,
                      item.length_seconds AS length_seconds,
                      item.thumbnail_url AS thumbnail_url,
                      item.playback_policy AS playback_policy,
                      item.library_visible AS library_visible,
                      item.is_short AS is_short,
                      item.added_at AS added_at,
                      item.updated_at AS updated_at
                    FROM lightious_playlist_items AS membership
                    JOIN lightious_playlists AS p
                      ON p.id = membership.playlist_id
                      AND p.profile_id = ?
                    JOIN lightious_items AS item
                      ON item.id = membership.item_id
                      AND item.profile_id = p.profile_id
                    WHERE membership.playlist_id = ?
                      AND item.is_short = 0
                    ORDER BY membership.position ASC, item.id ASC
                    """,
                    (profile.id, playlist.id),
                ).fetchall()
                playlists.append(
                    {
                        "id": playlist.id,
                        "name": playlist.name,
                        "items": [
                            item_to_json(_item_from_row(row)) for row in playlist_item_rows
                        ],
                    }
                )
            connection.execute(
                """
                UPDATE lightious_devices
                SET last_seen_at = ?
                WHERE id = ? AND revoked_at IS NULL
                """,
                (format_timestamp(utcnow()), device.id),
            )
            return {
                "deviceId": device.id,
                "account": crypto.account_display(profile.account_label),
                "revision": profile.revision,
                "mode": profile.mode,
                "channelFeedLimit": profile.channel_feed_limit,
                "hideWatched": profile.hide_watched,
                "blockedVideoIds": [row["video_id"] for row in blocked_rows],
                "items": [item_to_json(_item_from_row(row)) for row in item_rows],
                "channels": [
                    channel_to_json(_channel_from_row(row)) for row in channel_rows
                ],
                "playlists": playlists,
            }


def item_to_json(item: Item) -> dict:
    return {
        "id": item.id,
        "videoId": item.video_id,
        "title": item.title,
        "author": item.author,
        "authorId": item.author_ucid,
        "lengthSeconds": item.length_seconds,
        "thumbnailUrl": item.thumbnail_url,
        "playbackPolicy": item.playback_policy,
    }


def channel_to_json(channel: Channel) -> dict:
    return {
        "id": channel.id,
        "channelId": channel.ucid,
        "name": channel.title,
        "thumbnailUrl": channel.thumbnail_url,
        "playbackPolicy": channel.playback_policy,
    }


