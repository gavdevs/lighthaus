"""HTTP client for the stock TubeHaus upstream API.

Only ``/api/v1`` JSON routes and media URLs are called; Lighthaus never talks
to Google or YouTube directly. Upstream URLs, request bodies and auth headers
never appear in raised error messages or logs.
"""

from __future__ import annotations

import http.client
import json
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_RETRIES = 2
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
RETRY_BACKOFF_SECONDS = 0.2


class TubeHausError(RuntimeError):
    """Sanitized TubeHaus failure: no upstream URL, body or header values."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class TubeHausResponse:
    status: int
    body: bytes
    headers: dict[str, str] = field(default_factory=dict)

    def json(self):
        if not self.body:
            return None
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            # Raise outside the except block so neither __cause__ nor
            # __context__ retains the JSONDecodeError (whose .doc holds the
            # upstream body).
            pass
        raise TubeHausError("TubeHaus returned an invalid JSON response.") from None


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, origin: tuple[str, str]) -> None:
        super().__init__()
        self._origin = origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if (parsed.scheme.lower(), parsed.netloc.lower()) != self._origin:
            raise TubeHausError("TubeHaus attempted to redirect off-origin.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class TubeHausClient:
    """Bounded, retrying JSON client for one configured TubeHaus origin."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        auth_header: str | None = None,
        backoff: float = RETRY_BACKOFF_SECONDS,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("TubeHaus base URL must be an absolute http(s) URL.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("TubeHaus base URL must not embed credentials.")
        if parsed.query or parsed.fragment:
            raise ValueError("TubeHaus base URL must not include query or fragment.")
        self.base_url = base_url.rstrip("/")
        self._origin = (parsed.scheme.lower(), parsed.netloc.lower())
        self.timeout = timeout
        self.max_retries = max(0, int(max_retries))
        self._auth_header = auth_header.strip() if auth_header else None
        self._backoff = backoff
        handlers: list = [_SameOriginRedirectHandler(self._origin)]
        if opener is not None:
            self._opener = opener
        else:
            self._opener = urllib.request.build_opener(*handlers)

    def __repr__(self) -> str:
        return f"TubeHausClient(base_url={self.base_url!r}, timeout={self.timeout!r})"

    def _build_url(self, path: str, params: dict[str, object] | None = None) -> str:
        if not isinstance(path, str) or not path.startswith("/"):
            raise ValueError("TubeHaus path must be absolute and start with '/'.")
        if path.startswith("//") or "://" in path or "\r" in path or "\n" in path:
            raise ValueError("TubeHaus path must be a relative origin path.")
        url = self.base_url + path
        if params:
            filtered = [(key, str(value)) for key, value in params.items() if value is not None]
            if filtered:
                url = url + "?" + urllib.parse.urlencode(filtered)
        parsed = urllib.parse.urlsplit(url)
        if (parsed.scheme.lower(), parsed.netloc.lower()) != self._origin:
            raise ValueError("TubeHaus target must stay on the configured origin.")
        return url

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": "Lighthaus/0.1",
        }
        if self._auth_header:
            headers["Authorization"] = self._auth_header
        return headers

    def request(
        self,
        path: str,
        *,
        method: str = "GET",
        params: dict[str, object] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> TubeHausResponse:
        url = self._build_url(path, params)
        request_headers = self._headers()
        if headers:
            request_headers.update(headers)
        method_upper = method.upper()
        attempts = self.max_retries + 1 if method_upper in {"GET", "HEAD"} else 1
        request = urllib.request.Request(url, method=method_upper, headers=request_headers)
        last_error: TubeHausError | None = None
        error: TubeHausError | None = None
        for attempt in range(attempts):
            error = None
            try:
                with self._opener.open(request, timeout=timeout or self.timeout) as response:
                    status = response.status
                    raw = response.read(MAX_RESPONSE_BYTES + 1)
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise TubeHausError("TubeHaus response was too large.", status=status)
                    response_headers = {
                        key.lower(): value for key, value in response.headers.items()
                    }
                    return TubeHausResponse(status=status, body=raw, headers=response_headers)
            except urllib.error.HTTPError as exc:
                status = exc.code
                try:
                    exc.read(1024)
                except Exception:
                    pass
                finally:
                    exc.close()
                if status in (429, 500, 502, 503, 504) and attempt + 1 < attempts:
                    last_error = TubeHausError(
                        "TubeHaus is temporarily unavailable.", status=status
                    )
                    self._sleep_before_retry(attempt)
                    continue
                if status == 404:
                    error = TubeHausError(
                        "TubeHaus resource was not found.", status=status
                    )
                else:
                    error = TubeHausError("TubeHaus request failed.", status=status)
            except TubeHausError:
                raise
            except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError):
                if attempt + 1 < attempts:
                    last_error = TubeHausError("TubeHaus is temporarily unavailable.")
                    self._sleep_before_retry(attempt)
                    continue
                error = TubeHausError("TubeHaus is unreachable.")
            except (http.client.HTTPException, OSError):
                if attempt + 1 < attempts:
                    last_error = TubeHausError("TubeHaus is temporarily unavailable.")
                    self._sleep_before_retry(attempt)
                    continue
                error = TubeHausError("TubeHaus request failed.")
            # Raised outside every except block so neither __cause__ nor
            # __context__ (for URLError/HTTPError, whose .url/.headers carry
            # upstream details) is retained on the sanitized error.
            if error is not None:
                raise error
        raise last_error or TubeHausError("TubeHaus request failed.")

    def _sleep_before_retry(self, attempt: int) -> None:
        delay = self._backoff * (2**attempt)
        if delay > 0:
            time.sleep(delay)

    def get_json(self, path: str, params: dict[str, object] | None = None):
        response = self.request(path, method="GET", params=params)
        return response.json()
