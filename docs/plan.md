# Lightious → TubeHaus: build plan for Lighthaus

Date: 2026-12-29
Status: proposed — implementation starts only when the owner moves ticket 1 from blocked to ready.
Repo: `light/lighthaus` (new, local at `~/Projects/light/lighthaus`; no remote yet)
Replaces at cutover: `light/lightious-invidious` for the Light Phone III Lightious app
Upstream: TubeHaus on Isengard (stock image, already behind Cloudflare WARP with bgutil)

## 1. Outcome

Keep the LP3 Lightious app unchanged and move its backend off the Invidious fork onto
TubeHaus:

- Lighthaus serves the existing `/api/lightious/v1` contract and `/lightious` companion.
- TubeHaus remains the only component that talks to YouTube. It already does extraction,
  SABR playback, WARP egress, rotation and bgutil PO tokens.
- Every Lightious product rule survives: no Shorts, finite focused channel windows,
  `listen_only` / `watch_and_listen`, playlists, signed media capabilities, library-only
  browsing, no open discovery/recommendations.
- The existing library and device can cut over without re-entering data; rollback keeps the
  old service and database untouched.

Non-goals:

- No fork of TubeHaus, no patch to its image, no new YouTube client inside Lighthaus.
- No change to LP3 app behaviour or app-side schema. If a URL change is needed at cutover,
  the app is re-paired rather than modified.
- No multi-user account system, comments, related videos, recommendations, live streams,
  captions, storyboards or DASH/HLS in the Lighthaus path.
- No new public exposure. Tailnet/TSDProxy only.

## 2. Evidence behind the shape

From the LP3 app `~/Projects/light/lightious` (0.4.0) and server fork
`~/Projects/light/lightious-invidious` (branch `lightious`, `52462381`):

- The app hard-codes `/api/lightious/v1`; the companion lives under `/lightious`.
- Device route inventory (from `src/invidious/routing.cr`):
  - `POST /api/lightious/v1/pairings`
  - `GET /api/lightious/v1/pairings/:id`
  - `POST /api/lightious/v1/pairings/:id/activate`
  - `GET /api/lightious/v1/sync`
  - `GET /api/lightious/v1/feed` — deliberately 403
  - `GET /api/lightious/v1/history` — deliberately 403
  - `POST /api/lightious/v1/history/:id`
  - `GET /api/lightious/v1/popular` — deliberately 403
  - `GET /api/lightious/v1/search` — deliberately 403
  - `GET /api/lightious/v1/channel-feed`
  - `GET /api/lightious/v1/channels/:ucid/videos`
  - `GET /api/lightious/v1/channels/:ucid/search`
  - `GET /api/lightious/v1/videos/:id`
  - `GET` + `HEAD` + `OPTIONS /api/lightious/v1/media`
- `sync` returns `deviceId, account, revision, mode, channelFeedLimit, hideWatched,
  blockedVideoIds, items, channels, playlists` (playlists embed their items). `/sync`
  is the app's source of truth; the server never pushes.
- State is seven logical tables: `lightious_profiles`, `lightious_devices`,
  `lightious_pairings`, `lightious_items`, `lightious_channels`,
  `lightious_playlists`, `lightious_playlist_items`. Live server currently holds
  1 profile, 1 device, 19 channels, 95 items, 3 playlists, 94 playlist items.
- Device auth is a bearer token whose digest is stored; pairing uses a user code, poll
  secret and device bearer, all digested, with expiry and failed-attempt limits.
- Product rules in `lightious/`:
  - Shorts policy: a video is a Short if flagged `isShort`; else a 1–180 s video with a
    square/portrait stream is a Short. Ordinary short landscape videos remain valid;
    live and upcoming are never Shorts. Quarantined `blockedVideoIds` are filtered too.
  - `ChannelFeed`: per-channel recent window 1–5 (default 3), first uploads + streams
    pages only, never crawl an archive to fill a gap, 2 fetch workers, 60 s collect
    deadline, 5 min per-entry cache (256 channels), newest first with source tie-break,
    `failedChannelIds` returned so the phone can retry.
  - Library channel browse pages uploads + streams (30 per source, 60 max), drops
    duplicates/Shorts/quarantined/wrong-channel items, and uses signed continuation
    tokens. Channel search is bounded and bound to a whole-channel grant.
  - Video access requires an exact item grant or a whole-channel grant; exact item
    policy overrides channel policy; metadata omits related/recommendations and exposes
    only signed media URLs. `listen_only` exposes audio only; `watch_and_listen` also
    allows video/muxed.
  - Modes: `focused` (channel feed + pinned items; library browsing APIs denied) and
    `library` (whole channels can be browsed/searched); `hideWatched` and
    `channelFeedLimit` are profile settings synced to the phone.
- TubeHaus already answers Invidious-shaped `/api/v1` metadata and media routes, but has
  no `/api/lightious/v1`, no Lightious tables and no companion. Its server is open
  household mode (no accounts) and is reachable tailnet-only. Exact mapping of channel
  continuations, Shorts flags, stream formats and Range proxying is the first thing
  ticket 4/5 proves; it is not assumed here.

## 3. Architecture

```
LP3 Lightious app ──HTTPS──> TSDProxy ──> Lighthaus (Python, :8096)
                                             │  /api/lightious/v1/*   device JSON
                                             │  /lightious/*          companion HTML
                                             │  SQLite on /state
                                             └──HTTP──> TubeHaus /api/v1 + media
                                                              │
                                                              └── WARP + bgutil ──> YouTube
```

Decisions:

1. **Lighthaus is a sidecar, not TubeHaus code.** New repo, one process, stock TubeHaus.
   Through the tailnet URL (`LIGHTHAUS_TUBEHAUS_URL`); optionally an auth header for future
   TubeHaus accounts, but open household mode needs none. Lighthaus itself never contacts
   Google/YouTube and makes no outbound connections except to TubeHaus.
2. **Python 3.12 standard library only.** `ThreadingHTTPServer` with bounded request
   threads, `sqlite3`, `urllib`/`http.client`, `hmac`, `hashlib`, `html`. No pip or venv
   in the image. This matches TubeHaus's dependency-free server style and makes the
   container auditable.
3. **SQLite WAL** at `/state/lighthaus.db` (host `/mnt/cache/appdata/lighthaus/`).
   Port the seven-table model one-to-one (same logical columns/IDs, timestamps as UTC
   ISO strings or epoch integers; the codec is documented in the schema). Profile's
   `invidious_user_email` becomes `account_label`; nothing else needs an account system.
   IDs, revision numbers and device/pairing digests survive migration.
4. **Companion auth is one operator password.** `LIGHTHAUS_ADMIN_PASSWORD_HASH`
   (scrypt, generated by `python3 -m lighthaus.hash_password`), signed HttpOnly
   `SameSite=Lax` session cookie, CSRF token on every mutating form, login throttling.
   There are no Invidious accounts; `/sync` `account` is `LIGHTHAUS_ACCOUNT_LABEL`
   (default `Lightious`) masked the way the old `Pairing.account_display` masks an email.
   Multiple profiles remain possible, but all are managed by the one operator.
5. **Device protocol is byte-for-byte frozen.** Same paths, methods, JSON keys, status
   codes, error shapes, bearer/poll-secret headers and signed continuation behaviour.
   The old `src/invidious/routes/api/lightious/v1.cr`, `device_authorization.cr`,
   `media_capability.cr`, `channel_feed.cr`, `channel_continuation.cr` and
   `shorts_policy.cr` are the reference. Tests are written from them and from captured
   response shapes, not from memory.
   - Pairing failed-attempt semantics (ticket 1; the old fork's `failed_attempts`
     column was unused, so this is Lighthaus's documented choice): a wrong poll secret
     presented with an existing pairing id (poll status or activate) increments
     `failed_attempts` on that pairing row while leaving the response identical to the
     old error shape (404 on status, 409 on activate). At 5 failed attempts the pairing
     transitions to state `rejected`; a rejected pairing reports `rejected` to a
     valid poll secret, can no longer be claimed or activated, and is removed by the
     ordinary expired-pairing cleanup once its `expires_at` passes.
   - Pairing crypto layouts match the old Crystal code byte-for-byte: user-code digest
     `HMAC-SHA256(hmac_key, "lightious:user-code:v1\0" + normalized_code)`, poll-secret
     digest `HMAC-SHA256(hmac_key, "lightious:poll-secret:v1\0" + poll_secret)`, device
     bearer digest unkeyed `SHA-256(bearer)` hex. Later media capability and channel
     continuation signatures use the same NUL-joined domain layout (`domain\0device\0...\0`,
     hex HMAC-SHA256): `lightious:media-capability:v1\0device\0video\0author\0kind\0expires\0source`
     (author may be empty) and
     `lightious:channel-continuation:v1\0device\0channel\0expires\0continuation`.
   - Pairing route access mirrors the old `DeviceAuthorization` allowlist: only
     `/api/lightious/v1/pairings/[0-9a-f]{32}` (GET/HEAD) and
     `/api/lightious/v1/pairings/[0-9a-f]{32}/activate` (POST) are public pairing routes;
     any other `/api/lightious/v1/*` path (including a malformed pairing id) requires a
     device bearer first and then falls through to the handler or 404. `/api/lightious/v1/media`
     GET/HEAD goes through the media-capability path (never the device bearer), and
     `OPTIONS` stays public. `POST /pairings` abuse throttling (429 + `Retry-After`) from the old fork is
     not ported in ticket 1.
6. **Media URLs are capabilities, never TubeHaus URLs.** HMAC-SHA256 over device, video,
   kind (audio/video/muxed), selected format, issue/expiry. The `/media` handler verifies
   signature, expiry, device revocation, current grant and current playback policy on
   every request, then resolves the upstream stream itself and proxies bytes. Range and
   `If-Range` are forwarded; 200/206/416 headers pass through; redirects are followed
   only when the target stays on the configured TubeHaus origin; no cookies or arbitrary
   URLs; no open proxy. `OPTIONS` matches the old CORS/headers. Logs redact query strings.
7. **No Shorts from any exit.** One shared `shorts.py` module with unit tests; every
   device list/metadata/media path applies it plus the profile's `blockedVideoIds`.
   Where TubeHaus metadata lacks a badge or dimensions, the old conservative rule is
   used (do not invent a Short from duration alone).
8. **Companion stays a server-rendered, Lightious-shaped console.** Port the old
   `/lightious` pages/forms, notices, section anchors and CSS/markup from
   `views/lightious/*.ecr` and `lightious_control.cr`; rewrite the loops in Python
   templates. Pages: `/lightious`, `/lightious/library`, `/lightious/channels/:ucid`,
   `/lightious/playlists`, `/lightious/playlists/:id`, `/lightious/pair`, login/logout.
   All mutations bump profile revision so the phone's next `/sync` sees them.
9. **Trial then cutover, with rollback.** Trial: new Dockge stack `lighthaus` on host port
   8096, TSDProxy host `lighthaus` (tailnet only), state on `/mnt/cache/appdata/lighthaus`.
   Cutover: stop old Lightious, run the final migration, re-point the `lightious`
   TSDProxy hostname to Lighthaus so the phone's saved base URL and preserved device
   digest keep working (fallback: point the app at `lighthaus` and re-pair). The old
   Postgres data and old stack stay intact for rollback.

## 4. Contract mapping (what tickets 4–5 must pin down)

Explore these against the live TubeHaus instance during ticket 4, record one fixture per
case in `tests/fixtures/tubehaus/`, then code to the fixture and the old Crystal behaviour:

- Search (companion only): TubeHaus `/api/v1/search?q=&type=video|channel` page mapping;
  drop Shorts, wrong-channel items; cap result count/page.
- Channel identity: `/api/v1/channels/:ucid` → title, thumbnail, author id, tabs; channel
  redirects (`ChannelRedirect`) become the same 302 error JSON as old.
- Channel uploads/streams: `/api/v1/channels/:ucid/videos` and `/streams` with
  continuation/offset; map to the old page-size/merge/cursor rules; never fetch page 2
  for a feed refresh.
- Whole-channel search: `/api/v1/channels/:ucid/search?q=` (verify existence and paging);
  filter wrong channel, Shorts, blocked IDs.
- Video: `/api/v1/videos/:id` → title, author, published, views, length, live/upcoming,
  `isShort`, badges, formatStreams/adaptiveFormats dimensions/height and media URLs.
- Media resolution: which TubeHaus response field points at a Range-capable stream URL
  for audio/video/muxed; verify it redirects/stays on TubeHaus; keep only formats the old
  policy would expose. Do not send the browser a TubeHaus URL.
- Shorts detection fields available from TubeHaus; if its search lacks badges, map what
  it does have and record the fallback rule in tests.
- Timeouts/errors: TubeHaus 404/5xx/timeouts map to old Lightious error codes, never
  leaked upstream bodies or URLs.

If TubeHaus lacks a needed field or route, do not patch TubeHaus inside these tickets:
record the gap in the ticket, use the narrowest compatible fallback, and ask the owner.

## 5. Data migration

- Source of truth is the old `lightious-pg` Postgres data (live). Export each of the seven
  tables with `psql -Atc 'select row_to_json(t) from <table> t'` to JSONL; never print rows
  containing digests/secrets into logs.
- `tools/migrate_lightious.py --export-dir DIR --db /state/lighthaus.db`: creates schema if
  missing, imports profiles/devices/pairings/items/channels/playlists/playlist_items in
  foreign-key order, preserves IDs, digests, createdAt/updatedAt, revisions, modes,
  policies and flags; maps `invidious_user_email` to `account_label`; skips expired
  pairings per old semantics; `--dry-run` prints counts only; second run is a no-op.
- Validation report must show source count == target count per table and a sample
  `/sync` response built from the target DB with the preserved profile/device rows.
- Expected live parity at plan time: 1 profile, 1 device, 19 channels, 95 items,
  3 playlists, 94 playlist items (plus 1 pairing row, checked against expiry).
- Cutover delta: pause old service, take a fresh export, import, then switch the hostname.
  If anything mismatches, old service restarts on the old data; no dual-write.

## 6. Verification

Automated gates in every card: `python3 -m unittest discover -s tests -v` and
`python3 -m compileall -q lighthaus` (include `tools` once it exists). Integration tests run a fake TubeHaus HTTP
server (stdlib) that serves canned Invidious-shaped JSON and Range-capable bytes; no live
Google/YouTube/TubeHaus calls in unit tests.

End-to-end acceptance before cutover (ticket 6 runbook, owner-assisted on the phone):

1. Pair a fresh test device on the trial hostname; `/sync` and companion both show it.
2. Library: 19 channels / 95 items / 3 playlists / 94 playlist items visible after
   migration comparison; mobile `/sync` matches old `/sync` field-for-field for the same DB.
3. Focused mode: home feed returns newest windowed videos only, no Shorts, no archive
   crawl; a failed/slow channel appears in `failedChannelIds` and the rest succeed.
4. Library mode: channel videos pages with signed continuation; channel search bounded;
   wrong-channel and Shorts items never appear; damaged continuation gives 400.
5. Playback: `listen_only` audio plays and seeks; `watch_and_listen` video plays and seeks;
   Range 206 works; tampered/expired/wrong-device capability gives 403; revoked device
   gives 401; media stays on TubeHaus/WARP (no home IP exposure).
6. Companion: password login, CSRF rejection, add/edit/remove video/channel, playlist
   add/remove/reorder, mode/limit/hideWatched changes, pairing approve/revoke; every
   mutation bumps revision and phone sync reflects it.
7. Ops: `healthz`, container restart keeps state, no secrets in logs, bridge has no
   Google egress, TubeHaus health still shows WARP + bgutil, old service can be restored.

## 7. Ticket sequence

Each ticket is one Factory card, blocked until the owner moves it; merge card N before
starting N+1. Every brief repeats the frozen-contract rule and the test gates.

1. **Foundation** — package, config, SQLite schema, crypto, TubeHaus client, device auth,
   pairing lifecycle and `/sync` (all response shapes).
2. **Curation core + companion shell** — operator auth/CSRF, templates, library/channel/
   playlist mutations, modes/policies, profile settings, pairing approve/revoke pages.
3. **Companion discovery** — search, channel page browsing, playlist pickers, bulk actions
   and the remaining `lightious_control.cr` routes not in ticket 2.
4. **Device library API** — channel feed, channel videos/search, video metadata, history
   POST, Shorts policy, signed continuations, error semantics, device 403 routes.
5. **Signed media + Range proxy** — capability mint/verify, `/media` GET/HEAD/OPTIONS,
   policy/revocation recheck, streaming Range proxy, no open proxy.
6. **Packaging, migration, deploy runbook and verification harness** — container, compose
   and env template, migration tool and fixture tests, `tools/verify_lighthaus.py`,
   trial/cutover/rollback runbook; no live deployment without owner go.

## 8. Owner decisions

- No decision blocks tickets 1–5. Defaults chosen: single operator password, SQLite,
  keep `lightious` TSDProxy hostname at cutover, Python stdlib only.
- Ticket 6's live trial deployment, hostname swap and any new GitHub remote need the
  owner's explicit go. Rollback plan is a precondition of cutover.
