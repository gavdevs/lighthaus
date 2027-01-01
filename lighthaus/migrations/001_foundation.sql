-- Lighthaus foundation schema, ported one-to-one from the Lightious Postgres tables.
-- Timestamps are stored as UTC ISO-8601 strings with second precision:
-- YYYY-MM-DDTHH:MM:SSZ. Boolean columns are SQLite integers 0/1.

CREATE TABLE lightious_profiles (
  id TEXT NOT NULL PRIMARY KEY,
  account_label TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'focused',
  channel_feed_limit INTEGER NOT NULL DEFAULT 3,
  hide_watched INTEGER NOT NULL DEFAULT 1,
  revision INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  CONSTRAINT lightious_profiles_account_label_key UNIQUE (account_label),
  CONSTRAINT lightious_profiles_mode_check CHECK (mode IN ('library', 'focused')),
  CONSTRAINT lightious_profiles_channel_feed_limit_check CHECK (channel_feed_limit BETWEEN 1 AND 5),
  CONSTRAINT lightious_profiles_hide_watched_check CHECK (hide_watched IN (0, 1)),
  CONSTRAINT lightious_profiles_revision_check CHECK (revision >= 0)
);

CREATE TABLE lightious_devices (
  id TEXT NOT NULL PRIMARY KEY,
  profile_id TEXT NOT NULL,
  bearer_digest TEXT NOT NULL,
  label TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_seen_at TEXT,
  revoked_at TEXT,
  CONSTRAINT lightious_devices_bearer_digest_key UNIQUE (bearer_digest),
  CONSTRAINT lightious_devices_profile_id_fkey
    FOREIGN KEY (profile_id) REFERENCES lightious_profiles (id) ON DELETE CASCADE
);

CREATE INDEX lightious_devices_profile_id_idx ON lightious_devices (profile_id);

CREATE TABLE lightious_pairings (
  id TEXT NOT NULL PRIMARY KEY,
  user_code_digest TEXT NOT NULL,
  poll_secret_digest TEXT NOT NULL,
  device_bearer_digest TEXT NOT NULL,
  device_label TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'created',
  claimed_profile_id TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  claimed_at TEXT,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  CONSTRAINT lightious_pairings_user_code_digest_key UNIQUE (user_code_digest),
  CONSTRAINT lightious_pairings_poll_secret_digest_key UNIQUE (poll_secret_digest),
  CONSTRAINT lightious_pairings_device_bearer_digest_key UNIQUE (device_bearer_digest),
  CONSTRAINT lightious_pairings_state_check CHECK (state IN ('created', 'claimed', 'consumed', 'rejected')),
  CONSTRAINT lightious_pairings_failed_attempts_check CHECK (failed_attempts >= 0),
  CONSTRAINT lightious_pairings_claimed_profile_id_fkey
    FOREIGN KEY (claimed_profile_id) REFERENCES lightious_profiles (id) ON DELETE CASCADE
);

CREATE INDEX lightious_pairings_claimed_profile_id_idx ON lightious_pairings (claimed_profile_id);
CREATE INDEX lightious_pairings_expires_at_idx ON lightious_pairings (expires_at);

CREATE TABLE lightious_items (
  id TEXT NOT NULL PRIMARY KEY,
  profile_id TEXT NOT NULL,
  video_id TEXT NOT NULL,
  title TEXT NOT NULL,
  author TEXT NOT NULL,
  author_ucid TEXT,
  length_seconds INTEGER NOT NULL DEFAULT 0,
  thumbnail_url TEXT,
  playback_policy TEXT NOT NULL DEFAULT 'listen_only',
  library_visible INTEGER NOT NULL DEFAULT 1,
  is_short INTEGER NOT NULL DEFAULT 0,
  added_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  CONSTRAINT lightious_items_profile_video_key UNIQUE (profile_id, video_id),
  CONSTRAINT lightious_items_video_id_check CHECK (length(video_id) = 11 AND video_id NOT GLOB '*[^A-Za-z0-9_-]*'),
  CONSTRAINT lightious_items_author_ucid_check CHECK (author_ucid IS NULL OR (length(author_ucid) = 24 AND substr(author_ucid, 1, 2) = 'UC' AND author_ucid NOT GLOB '*[^A-Za-z0-9_-]*')),
  CONSTRAINT lightious_items_length_seconds_check CHECK (length_seconds >= 0),
  CONSTRAINT lightious_items_playback_policy_check CHECK (playback_policy IN ('listen_only', 'watch_and_listen')),
  CONSTRAINT lightious_items_library_visible_check CHECK (library_visible IN (0, 1)),
  CONSTRAINT lightious_items_is_short_check CHECK (is_short IN (0, 1)),
  CONSTRAINT lightious_items_profile_id_fkey
    FOREIGN KEY (profile_id) REFERENCES lightious_profiles (id) ON DELETE CASCADE
);

CREATE INDEX lightious_items_profile_added_at_idx ON lightious_items (profile_id, added_at DESC);
CREATE INDEX lightious_items_profile_library_added_at_idx
  ON lightious_items (profile_id, added_at DESC)
  WHERE library_visible = 1 AND is_short = 0;

CREATE TABLE lightious_channels (
  id TEXT NOT NULL PRIMARY KEY,
  profile_id TEXT NOT NULL,
  ucid TEXT NOT NULL,
  title TEXT NOT NULL,
  thumbnail_url TEXT,
  playback_policy TEXT NOT NULL DEFAULT 'listen_only',
  added_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  CONSTRAINT lightious_channels_profile_ucid_key UNIQUE (profile_id, ucid),
  CONSTRAINT lightious_channels_ucid_check CHECK (length(ucid) = 24 AND substr(ucid, 1, 2) = 'UC' AND ucid NOT GLOB '*[^A-Za-z0-9_-]*'),
  CONSTRAINT lightious_channels_playback_policy_check CHECK (playback_policy IN ('listen_only', 'watch_and_listen')),
  CONSTRAINT lightious_channels_profile_id_fkey
    FOREIGN KEY (profile_id) REFERENCES lightious_profiles (id) ON DELETE CASCADE
);

CREATE INDEX lightious_channels_profile_added_at_idx ON lightious_channels (profile_id, added_at DESC);

CREATE TABLE lightious_playlists (
  id TEXT NOT NULL PRIMARY KEY,
  profile_id TEXT NOT NULL,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  CONSTRAINT lightious_playlists_name_check CHECK (length(CAST(name AS BLOB)) BETWEEN 1 AND 100),
  CONSTRAINT lightious_playlists_profile_id_fkey
    FOREIGN KEY (profile_id) REFERENCES lightious_profiles (id) ON DELETE CASCADE
);

CREATE INDEX lightious_playlists_profile_created_at_idx ON lightious_playlists (profile_id, created_at DESC);

CREATE TABLE lightious_playlist_items (
  playlist_id TEXT NOT NULL,
  item_id TEXT NOT NULL,
  position INTEGER NOT NULL,
  added_at TEXT NOT NULL,
  CONSTRAINT lightious_playlist_items_pkey PRIMARY KEY (playlist_id, item_id),
  CONSTRAINT lightious_playlist_items_playlist_position_key UNIQUE (playlist_id, position),
  CONSTRAINT lightious_playlist_items_position_check CHECK (position >= 0),
  CONSTRAINT lightious_playlist_items_playlist_id_fkey
    FOREIGN KEY (playlist_id) REFERENCES lightious_playlists (id) ON DELETE CASCADE,
  CONSTRAINT lightious_playlist_items_item_id_fkey
    FOREIGN KEY (item_id) REFERENCES lightious_items (id) ON DELETE CASCADE
);

CREATE INDEX lightious_playlist_items_item_id_idx ON lightious_playlist_items (item_id);
