"""ThreadingHTTPServer application for the Lightious /api/lightious/v1 contract."""

from __future__ import annotations

import json
import logging
import re
import secrets
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from . import crypto
from .config import Config
from .db import Database
from .store import LightiousStore
from .timestamps import format_timestamp, parse_timestamp, utcnow

MAX_JSON_BODY_BYTES = 4096
# Hard cap on any request body we are willing to frame on the socket. Larger
# declared bodies are rejected and the connection is closed so unread bytes can
# never be parsed as a following request.
MAX_REQUEST_BODY_BYTES = 64 * 1024
_DIGITS_RE = re.compile(r"^[0-9]+$")

API_PREFIX = "/api/lightious/v1"

# Complete 15-route device inventory from the old routing.cr.
ROUTES: tuple[tuple[str, str], ...] = (
    ("POST", f"{API_PREFIX}/pairings"),
    ("GET", f"{API_PREFIX}/pairings/:id"),
    ("POST", f"{API_PREFIX}/pairings/:id/activate"),
    ("GET", f"{API_PREFIX}/sync"),
    ("GET", f"{API_PREFIX}/feed"),
    ("GET", f"{API_PREFIX}/history"),
    ("POST", f"{API_PREFIX}/history/:id"),
    ("GET", f"{API_PREFIX}/popular"),
    ("GET", f"{API_PREFIX}/search"),
    ("GET", f"{API_PREFIX}/channel-feed"),
    ("GET", f"{API_PREFIX}/channels/:ucid/videos"),
    ("GET", f"{API_PREFIX}/channels/:ucid/search"),
    ("GET", f"{API_PREFIX}/videos/:id"),
    ("GET", f"{API_PREFIX}/media"),
    ("OPTIONS", f"{API_PREFIX}/media"),
)

# The old DeviceAuthorization middleware only treated a canonical 32-char
# lowercase hex pairing id as a public route; any other pairing path went
# through the device-bearer check before the handler ran.
PAIRING_ID_RE = re.compile(r"^[0-9a-f]{32}$")

_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("POST", re.compile(r"^/api/lightious/v1/pairings$"), "create_pairing"),
    ("GET", re.compile(r"^/api/lightious/v1/pairings/(?P<id>[^/]+)$"), "pairing_status"),
    ("HEAD", re.compile(r"^/api/lightious/v1/pairings/(?P<id>[^/]+)$"), "pairing_status"),
    (
        "POST",
        re.compile(r"^/api/lightious/v1/pairings/(?P<id>[^/]+)/activate$"),
        "activate_pairing",
    ),
    ("GET", re.compile(r"^/api/lightious/v1/sync$"), "sync"),
    ("GET", re.compile(r"^/api/lightious/v1/feed$"), "feed"),
    ("GET", re.compile(r"^/api/lightious/v1/history$"), "history"),
    ("POST", re.compile(r"^/api/lightious/v1/history/(?P<id>[^/]+)$"), "mark_watched"),
    ("GET", re.compile(r"^/api/lightious/v1/popular$"), "popular"),
    ("GET", re.compile(r"^/api/lightious/v1/search$"), "search"),
    ("GET", re.compile(r"^/api/lightious/v1/channel-feed$"), "channel_feed"),
    (
        "GET",
        re.compile(r"^/api/lightious/v1/channels/(?P<ucid>[^/]+)/videos$"),
        "channel_videos",
    ),
    (
        "GET",
        re.compile(r"^/api/lightious/v1/channels/(?P<ucid>[^/]+)/search$"),
        "channel_search",
    ),
    ("GET", re.compile(r"^/api/lightious/v1/videos/(?P<id>[^/]+)$"), "video"),
    ("GET", re.compile(r"^/api/lightious/v1/media$"), "media"),
    ("HEAD", re.compile(r"^/api/lightious/v1/media$"), "media"),
    ("OPTIONS", re.compile(r"^/api/lightious/v1/media$"), "media_options"),
)

# Routes implemented in this foundation ticket. Any other known route still
# requires a device bearer and then reports the old error shape until its own
# ticket lands.
IMPLEMENTED_ACTIONS = {
    "create_pairing",
    "pairing_status",
    "activate_pairing",
    "sync",
}
FIXED_DENY_ACTIONS = {"feed", "history", "popular", "search"}

FIXED_DISCOVERY_DENIED_MESSAGE = "Open discovery is no longer available in Lightious."
NOT_IMPLEMENTED_MESSAGE = "This endpoint is not available yet."

BEARER_INVALID_HEADER = 'Bearer realm="Lightious", error="invalid_token"'
MEDIA_INVALID_HEADER = 'Bearer realm="Lightious media", error="invalid_token"'


class ApiResponse:
    __slots__ = ("status", "payload", "headers", "raw_body", "content_type")

    def __init__(
        self,
        status: int,
        payload: object | None = None,
        *,
        headers: dict[str, str] | None = None,
        raw_body: bytes | None = None,
        content_type: str | None = None,
    ) -> None:
        self.status = status
        self.payload = payload
        self.headers = headers or {}
        self.raw_body = raw_body
        self.content_type = content_type


def error_response(
    status: int,
    message: str,
    *,
    headers: dict[str, str] | None = None,
    extra: dict[str, object] | None = None,
) -> ApiResponse:
    payload: dict[str, object] = {"error": message}
    if extra:
        payload.update(extra)
    return ApiResponse(status, payload, headers=headers)


def json_response(status: int, payload: object) -> ApiResponse:
    return ApiResponse(status, payload)


def _hide_route(path: str, method: str) -> ApiResponse:
    """Mirror the old lockdown_handler.hide_route 404 response."""
    headers = {
        "Cache-Control": "no-store",
        "X-Robots-Tag": "noindex, nofollow",
    }
    if path.startswith("/api/"):
        return ApiResponse(404, {"error": "Not found."}, headers=headers)
    return ApiResponse(
        404,
        headers=headers,
        raw_body=b"Not found.",
        # The old handler skipped the body content type on HEAD as well.
        content_type=None if method == "HEAD" else "text/plain; charset=utf-8",
    )


class LighthausApp:
    """Route dispatcher plus device API handlers (no I/O server loop)."""

    def __init__(self, config: Config, database: Database, tubehaus=None) -> None:
        self.config = config
        self.database = database
        self.store = LightiousStore(database, config.hmac_key)
        self.tubehaus = tubehaus

    # --- routing ----------------------------------------------------------

    def match(self, method: str, path: str):
        method_upper = method.upper()
        # HEAD mirrors GET routing the way the old server did, while explicit
        # HEAD entries keep media and pairing classification unambiguous.
        methods = (method_upper,)
        if method_upper == "HEAD":
            methods = ("HEAD", "GET")
        for wanted in methods:
            for route_method, pattern, action in _PATTERNS:
                if route_method != wanted:
                    continue
                match = pattern.match(path)
                if match:
                    return action, match.groupdict()
        return None

    def handle(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> ApiResponse:
        normalized_headers = {
            key.lower(): value for key, value in (headers or {}).items()
        }
        matched = self.match(method, path)
        if matched is None:
            if path == f"{API_PREFIX}/media" and method.upper() != "OPTIONS":
                # Old allowlist: media methods other than GET/HEAD/OPTIONS are
                # Deny -> hide_route 404, never the device-bearer check.
                return _hide_route(path, method.upper())
            if (
                (path.startswith(f"{API_PREFIX}/") or path == API_PREFIX)
                and method.upper() != "OPTIONS"
            ):
                # The old middleware required a device bearer for every
                # Lightious API path that was not a public pairing/media
                # route, before routing decided 404. OPTIONS stayed public.
                if self.authenticate_device(normalized_headers) is None:
                    return error_response(
                        401,
                        "Invalid device credential.",
                        headers={"WWW-Authenticate": BEARER_INVALID_HEADER},
                    )
            return _hide_route(path, method.upper())
        action, params = matched

        if action == "create_pairing":
            return self.create_pairing(body)
        if action in {"pairing_status", "activate_pairing"}:
            if not PAIRING_ID_RE.fullmatch(params["id"]):
                # Mirror the old allowlist ordering: a malformed pairing id is
                # not a public pairing route, so it needs a device bearer first
                # and then fails the handler's poll-secret check.
                if self.authenticate_device(normalized_headers) is None:
                    return error_response(
                        401,
                        "Invalid device credential.",
                        headers={"WWW-Authenticate": BEARER_INVALID_HEADER},
                    )
                return error_response(401, "Invalid pairing credential.")
            if action == "pairing_status":
                return self.pairing_status(params["id"], normalized_headers)
            return self.activate_pairing(params["id"], normalized_headers)
        if action == "media_options":
            return ApiResponse(
                204,
                headers={"Allow": "GET, HEAD, OPTIONS", "Cache-Control": "no-store"},
            )
        if action == "media":
            # Ticket 5 replaces this with signed-capability verification and the
            # streaming Range proxy. Until then keep the old error shape. Both
            # GET and HEAD land here, matching the old MediaCapability access
            # class (never the device-bearer check).
            return error_response(
                401,
                "Invalid or expired media capability.",
                headers={"WWW-Authenticate": MEDIA_INVALID_HEADER},
            )

        device = self.authenticate_device(normalized_headers)
        if device is None:
            return error_response(
                401,
                "Invalid device credential.",
                headers={"WWW-Authenticate": BEARER_INVALID_HEADER},
            )

        if action == "sync":
            payload = self.store.build_sync_payload(device)
            if payload is None:
                return error_response(
                    401,
                    "Invalid device credential.",
                    headers={"WWW-Authenticate": BEARER_INVALID_HEADER},
                )
            return json_response(200, payload)

        if action in FIXED_DENY_ACTIONS:
            return error_response(403, FIXED_DISCOVERY_DENIED_MESSAGE)

        if action in IMPLEMENTED_ACTIONS:
            # Unreachable: handled above without a device bearer.
            return error_response(404, "Not found.")

        # Known routes whose ticket has not landed yet keep the old error shape.
        return error_response(501, NOT_IMPLEMENTED_MESSAGE)

    # --- auth -------------------------------------------------------------

    def authenticate_device(self, headers: dict[str, str]):
        digest = crypto.authorization_bearer_digest(headers.get("authorization"))
        if digest is None:
            return None
        return self.store.active_device(digest)

    @staticmethod
    def bearer_token(headers: dict[str, str]) -> str | None:
        authorization = headers.get("authorization")
        if not isinstance(authorization, str) or not authorization.startswith("Bearer "):
            return None
        token = authorization[len("Bearer ") :].strip()
        return token or None

    # --- pairing handlers -------------------------------------------------

    def create_pairing(self, body: bytes) -> ApiResponse:
        if len(body) > MAX_JSON_BODY_BYTES:
            return error_response(400, "Invalid JSON body.")
        try:
            parsed = json.loads(body.decode("utf-8")) if body else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            return error_response(400, "Invalid JSON body.")
        if not isinstance(parsed, dict):
            return error_response(400, "Invalid JSON body.")

        raw_label = parsed.get("deviceLabel")
        device_label = (
            re.sub(r"[ \t\r\n\f\v]+", " ", raw_label).strip()
            if isinstance(raw_label, str)
            else ""
        )
        if not device_label or len(device_label.encode("utf-8")) > 64:
            return error_response(400, "Device label must be between 1 and 64 bytes.")

        bearer_digest = parsed.get("deviceBearerDigest")
        if not crypto.valid_device_bearer_digest(bearer_digest):
            return error_response(400, "Invalid device credential digest.")

        try:
            pairing_id, user_code, poll_secret, expires_at = self.store.create_pairing(
                device_label,
                bearer_digest,
                ttl_minutes=self.config.pairing_ttl_minutes,
            )
        except sqlite3.Error:
            return error_response(409, "Could not create a unique pairing. Try again.")

        return json_response(
            201,
            {
                "pairingId": pairing_id,
                "userCode": user_code,
                "pollSecret": poll_secret,
                "verificationUrl": self.config.verification_url,
                "expiresAt": _rfc3339(expires_at),
            },
        )

    def pairing_status(self, pairing_id: str, headers: dict[str, str]) -> ApiResponse:
        secret = self.bearer_token(headers)
        digest = crypto.poll_secret_digest(self.config.hmac_key, secret) if secret else None
        if digest is None:
            return error_response(401, "Invalid pairing credential.")

        pairing = self.store.pairing_status(pairing_id, digest)
        if pairing is None:
            return error_response(404, "Pairing not found.")

        now = utcnow()
        if parse_timestamp(pairing.expires_at) <= now and pairing.state != "consumed":
            state = "expired"
        elif pairing.state == "created":
            state = "pending"
        else:
            state = pairing.state

        payload: dict[str, object] = {
            "state": state,
            "deviceLabel": pairing.device_label,
            "expiresAt": pairing.expires_at,
        }
        if pairing.claimed_account_label is not None:
            payload["account"] = crypto.account_display(pairing.claimed_account_label)
        return json_response(200, payload)

    def activate_pairing(self, pairing_id: str, headers: dict[str, str]) -> ApiResponse:
        secret = self.bearer_token(headers)
        digest = crypto.poll_secret_digest(self.config.hmac_key, secret) if secret else None
        if digest is None:
            return error_response(401, "Invalid pairing credential.")

        device = self.store.activate_pairing(
            pairing_id,
            digest,
            secrets.token_hex(16),
            utcnow(),
        )
        if device is None:
            return error_response(409, "Pairing is not approved or has expired.")
        return json_response(
            200,
            {
                "deviceId": device.id,
                "account": crypto.account_display(device.account_label),
            },
        )


def _rfc3339(moment) -> str:
    return format_timestamp(moment)


class LighthausHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address, app: LighthausApp, max_threads: int = 32) -> None:
        super().__init__(server_address, LighthausRequestHandler)
        self.app = app
        self.max_threads = max_threads
        self._thread_slots = threading.BoundedSemaphore(max_threads)

    def process_request(self, request, client_address):
        # Never block the accept loop behind a full worker pool: stalled
        # clients must not pin new connections in the listen backlog.
        if not self._thread_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._thread_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._thread_slots.release()


class LighthausRequestHandler(BaseHTTPRequestHandler):
    server_version = "Lighthaus"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    # Socket timeout per read/write: a client stalling mid-header or
    # mid-declared-body cannot hold a worker forever (BaseHTTPRequestHandler
    # closes the connection on TimeoutError).
    timeout = 15.0

    def _dispatch(self, method: str) -> None:
        parsed = urlsplit(self.path)
        body, framing_error = self._read_request_body(method)
        if framing_error is not None:
            self._send(framing_error, method)
            return
        headers = {key: value for key, value in self.headers.items()}
        response = self.server.app.handle(method, parsed.path, headers=headers, body=body)
        self._send(response, method)

    @staticmethod
    def _parse_content_length(values: list[str]) -> tuple[int | None, bool]:
        """Return (length, valid). Multiple identical values are tolerated."""
        tokens: list[str] = []
        for value in values:
            for part in value.split(","):
                tokens.append(part.strip())
        if not tokens or any(not _DIGITS_RE.fullmatch(token) for token in tokens):
            return None, False
        if len(set(tokens)) != 1:
            return None, False
        normalized = tokens[0].lstrip("0") or "0"
        if len(normalized) > len(str(MAX_REQUEST_BODY_BYTES)):
            return None, True
        length = int(normalized)
        if length > MAX_REQUEST_BODY_BYTES:
            return None, True
        return length, True

    def _read_request_body(self, method: str) -> tuple[bytes, ApiResponse | None]:
        if self.headers.get_all("Transfer-Encoding"):
            # Chunked and any other transfer coding are unsupported; the body
            # framing is unknown, so the connection must not be reused.
            self.close_connection = True
            return b"", error_response(400, "Unsupported Transfer-Encoding.")

        length_values = self.headers.get_all("Content-Length") or []
        if not length_values:
            length = 0
        else:
            length, valid = self._parse_content_length(length_values)
            if not valid:
                self.close_connection = True
                return b"", error_response(400, "Invalid Content-Length.")
            if length is None:
                self.close_connection = True
                return b"", error_response(400, "Request body is too large.")

        if length == 0:
            return b"", None

        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(remaining)
            if not chunk:
                self.close_connection = True
                return b"", error_response(400, "Incomplete request body.")
            chunks.append(chunk)
            remaining -= len(chunk)
        raw_body = b"".join(chunks)

        # Only JSON-mutating methods hand the body to the application; bodies
        # on GET/HEAD/DELETE/OPTIONS are still consumed so keep-alive framing
        # stays synchronized.
        if method in {"POST", "PUT", "PATCH"}:
            return raw_body, None
        return b"", None

    def _send(self, response: ApiResponse, method: str) -> None:
        status = response.status
        if response.raw_body is not None:
            payload_bytes = response.raw_body
        elif response.payload is not None:
            payload_bytes = json.dumps(response.payload, separators=(",", ":")).encode("utf-8")
        else:
            payload_bytes = b""
        self.send_response(status)
        for key, value in response.headers.items():
            if key.lower() == "cache-control":
                continue
            self.send_header(key, value)
        content_type = response.content_type
        if content_type is None and response.payload is not None:
            content_type = "application/json"
        if content_type is not None:
            self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", response.headers.get("Cache-Control", "no-store"))
        if not (status == 204 or 100 <= status < 200):
            # RFC 7230 §3.3.2 forbids Content-Length on 1xx and 204 responses.
            self.send_header("Content-Length", str(len(payload_bytes)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if method != "HEAD" and payload_bytes and not (status == 204 or 100 <= status < 200):
            self.wfile.write(payload_bytes)

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_OPTIONS(self) -> None:
        self._dispatch("OPTIONS")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def log_message(self, format: str, *args) -> None:
        # Never log query strings, headers or request bodies.
        message = (format % args).split("?", 1)[0]
        logging.getLogger("lighthaus.http").info("%s %s", self.address_string(), message)
