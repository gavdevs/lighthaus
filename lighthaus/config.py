"""Environment configuration for Lighthaus.

Configuration is read from ``LIGHTHAUS_*`` variables and validated fail-closed
before the server binds a socket or opens the database. Error messages name
the offending variable but never include its value.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from .passwords import ScryptHashError, validate_scrypt_hash

DEFAULT_BIND = "0.0.0.0"
DEFAULT_PORT = 8096
DEFAULT_ACCOUNT_LABEL = "Lightious"
DEFAULT_PAIRING_TTL_MINUTES = 10
MIN_HMAC_KEY_BYTES = 32
MAX_ACCOUNT_LABEL_BYTES = 254

_WEAK_HMAC_MARKERS = (
    "change_me",
    "changeme",
    "change-me",
    "replace_me",
    "replace-me",
    "your_hmac",
    "your-hmac",
    "placeholder",
    "insecure",
)

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class ConfigError(ValueError):
    """Raised when the Lighthaus environment is incomplete or unsafe."""


def _raw(environ: dict[str, str], name: str) -> str | None:
    value = environ.get(name)
    return value if isinstance(value, str) else None


def _required(environ: dict[str, str], name: str) -> str:
    value = _raw(environ, name)
    if value is None or value == "" or value.strip() == "":
        raise ConfigError(f"{name} is required.")
    return value


def _validate_hmac_key(value: str) -> str:
    if value != value.strip() or _CONTROL_RE.search(value):
        raise ConfigError("LIGHTHAUS_HMAC_KEY must not contain whitespace padding or control characters.")
    if len(value.encode("utf-8")) < MIN_HMAC_KEY_BYTES:
        raise ConfigError(
            f"LIGHTHAUS_HMAC_KEY must be at least {MIN_HMAC_KEY_BYTES} bytes of random secret."
        )
    lowered = value.casefold()
    if any(marker in lowered for marker in _WEAK_HMAC_MARKERS):
        raise ConfigError("LIGHTHAUS_HMAC_KEY must be replaced with a real random secret.")
    return value


def _validate_admin_hash(value: str) -> str:
    try:
        validate_scrypt_hash(value)
    except ScryptHashError as exc:
        raise ConfigError(
            "LIGHTHAUS_ADMIN_PASSWORD_HASH must be a valid scrypt hash "
            "(generate with: python3 -m lighthaus.hash_password)."
        ) from exc
    return value.strip()


def _validate_http_url(value: str, name: str, *, allow_http_local: bool) -> str:
    if value != value.strip() or _CONTROL_RE.search(value) or any(ch.isspace() for ch in value):
        raise ConfigError(f"{name} must be an absolute URL without whitespace.")
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ConfigError(f"{name} must be a valid absolute URL.") from None
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not hostname:
        raise ConfigError(f"{name} must be an absolute http(s) URL.")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError(f"{name} must not embed credentials.")
    if parsed.query or parsed.fragment:
        raise ConfigError(f"{name} must not include a query string or fragment.")
    hostname = hostname.lower()
    if scheme == "http" and not allow_http_local:
        raise ConfigError(f"{name} must use HTTPS.")
    if scheme == "http" and allow_http_local:
        local = hostname in {"localhost", "127.0.0.1", "::1"}
        if not local:
            raise ConfigError(
                f"{name} must be an absolute HTTPS URL (HTTP is allowed for localhost or loopback development)."
            )
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError(f"{name} has an invalid port.")
    path = parsed.path.rstrip("/")
    netloc = parsed.netloc
    return urlunsplit((scheme, netloc, path, "", ""))


def _validate_tubehaus_url(value: str) -> str:
    if value != value.strip() or _CONTROL_RE.search(value) or any(ch.isspace() for ch in value):
        raise ConfigError("LIGHTHAUS_TUBEHAUS_URL must be an absolute URL without whitespace.")
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ConfigError("LIGHTHAUS_TUBEHAUS_URL must be a valid absolute URL.") from None
    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        raise ConfigError("LIGHTHAUS_TUBEHAUS_URL must be an absolute http(s) URL.")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError("LIGHTHAUS_TUBEHAUS_URL must not embed credentials.")
    if parsed.query or parsed.fragment:
        raise ConfigError("LIGHTHAUS_TUBEHAUS_URL must not include a query string or fragment.")
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError("LIGHTHAUS_TUBEHAUS_URL has an invalid port.")
    path = parsed.path.rstrip("/")
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, path, "", ""))


def _validate_bind(value: str) -> str:
    text = value.strip()
    if not text or text != value or _CONTROL_RE.search(text) or any(ch.isspace() for ch in text):
        raise ConfigError("LIGHTHAUS_BIND must be an IP address or hostname.")
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        pass
    if _HOSTNAME_RE.fullmatch(text):
        labels = text.split(".")
        if all(label.isdigit() for label in labels):
            raise ConfigError("LIGHTHAUS_BIND must be an IP address or hostname.")
        return text
    raise ConfigError("LIGHTHAUS_BIND must be an IP address or hostname.")


def _validate_port(value: str) -> int:
    text = value
    if not re.fullmatch(r"[0-9]{1,5}", text):
        raise ConfigError("LIGHTHAUS_PORT must be an integer between 1 and 65535.")
    port = int(text)
    if not 1 <= port <= 65535:
        raise ConfigError("LIGHTHAUS_PORT must be an integer between 1 and 65535.")
    return port


def _validate_account_label(value: str) -> str:
    text = value.strip()
    if not text or _CONTROL_RE.search(text):
        raise ConfigError("LIGHTHAUS_ACCOUNT_LABEL must be a non-empty single-line label.")
    if len(text.encode("utf-8")) > MAX_ACCOUNT_LABEL_BYTES:
        raise ConfigError("LIGHTHAUS_ACCOUNT_LABEL is too long.")
    return text


@dataclass(frozen=True)
class Config:
    tubehaus_url: str
    state_dir: str
    hmac_key: str = field(repr=False)
    admin_password_hash: str = field(repr=False)
    account_label: str = DEFAULT_ACCOUNT_LABEL
    bind: str = DEFAULT_BIND
    port: int = DEFAULT_PORT
    public_url: str = ""
    pairing_ttl_minutes: int = DEFAULT_PAIRING_TTL_MINUTES
    tubehaus_timeout_seconds: float = 10.0

    @property
    def db_path(self) -> str:
        return os.path.join(self.state_dir, "lighthaus.db")

    @property
    def verification_url(self) -> str:
        base = self.public_url.rstrip("/")
        return f"{base}/lightious/pair" if base else "/lightious/pair"

    def __repr__(self) -> str:
        return (
            "Config("
            f"tubehaus_url={self.tubehaus_url!r}, state_dir={self.state_dir!r}, "
            "hmac_key=<redacted>, admin_password_hash=<redacted>, "
            f"account_label={self.account_label!r}, bind={self.bind!r}, port={self.port!r}, "
            f"public_url={self.public_url!r}, pairing_ttl_minutes={self.pairing_ttl_minutes!r})"
        )

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> "Config":
        env = os.environ if environ is None else environ

        tubehaus_url = _validate_tubehaus_url(_required(env, "LIGHTHAUS_TUBEHAUS_URL"))

        state_dir = _required(env, "LIGHTHAUS_STATE_DIR")
        if "\x00" in state_dir or _CONTROL_RE.search(state_dir):
            raise ConfigError("LIGHTHAUS_STATE_DIR is not a valid path.")
        if state_dir != state_dir.strip():
            raise ConfigError("LIGHTHAUS_STATE_DIR must not have leading or trailing whitespace.")

        hmac_key = _validate_hmac_key(_required(env, "LIGHTHAUS_HMAC_KEY"))
        admin_password_hash = _validate_admin_hash(
            _required(env, "LIGHTHAUS_ADMIN_PASSWORD_HASH")
        )

        raw_label = _raw(env, "LIGHTHAUS_ACCOUNT_LABEL")
        if raw_label is None:
            account_label = DEFAULT_ACCOUNT_LABEL
        else:
            account_label = _validate_account_label(raw_label)

        raw_bind = _raw(env, "LIGHTHAUS_BIND")
        bind = DEFAULT_BIND if raw_bind is None else _validate_bind(raw_bind)

        raw_port = _raw(env, "LIGHTHAUS_PORT")
        port = DEFAULT_PORT if raw_port is None else _validate_port(raw_port)

        raw_public_url = _raw(env, "LIGHTHAUS_PUBLIC_URL")
        if raw_public_url is None or raw_public_url.strip() == "":
            public_url = ""
        else:
            public_url = _validate_http_url(
                raw_public_url, "LIGHTHAUS_PUBLIC_URL", allow_http_local=True
            )

        raw_ttl = _raw(env, "LIGHTHAUS_PAIRING_TTL_MINUTES")
        if raw_ttl is None or raw_ttl == "":
            ttl = DEFAULT_PAIRING_TTL_MINUTES
        else:
            if not re.fullmatch(r"[0-9]{1,2}", raw_ttl):
                raise ConfigError(
                    "LIGHTHAUS_PAIRING_TTL_MINUTES must be an integer between 1 and 60."
                )
            ttl = int(raw_ttl)
            if not 1 <= ttl <= 60:
                raise ConfigError(
                    "LIGHTHAUS_PAIRING_TTL_MINUTES must be an integer between 1 and 60."
                )

        return cls(
            tubehaus_url=tubehaus_url,
            state_dir=state_dir,
            hmac_key=hmac_key,
            admin_password_hash=admin_password_hash,
            account_label=account_label,
            bind=bind,
            port=port,
            public_url=public_url,
            pairing_ttl_minutes=ttl,
        )
