"""Pairing, device bearer and HMAC helpers ported from the Lightious service."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

USER_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
USER_CODE_LENGTH = 12

POLL_SECRET_PREFIX = "lpt_poll_"
DEVICE_BEARER_PREFIX = "lpt_device_"

SECRET_BYTES = 32
ENCODED_SECRET_BYTESIZE = 43
SHA256_HEX_BYTESIZE = 64

USER_CODE_DIGEST_DOMAIN = "lightious:user-code:v1"
POLL_SECRET_DIGEST_DOMAIN = "lightious:poll-secret:v1"
MEDIA_CAPABILITY_SIGNATURE_DOMAIN = "lightious:media-capability:v1"
CHANNEL_CONTINUATION_SIGNATURE_DOMAIN = "lightious:channel-continuation:v1"

_BASE64URL_FINAL_CHARS = "AEIMQUYcgkosw048"
_SHA256_HEX_CHARS = set("0123456789abcdef")
_BASE64URL_CHARS = set(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)


def constant_time_compare(left: str | bytes, right: str | bytes) -> bool:
    left_bytes = left.encode("utf-8") if isinstance(left, str) else left
    right_bytes = right.encode("utf-8") if isinstance(right, str) else right
    return hmac.compare_digest(left_bytes, right_bytes)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def domain_hmac_hex(key: str, domain: str, value: str) -> str:
    message = f"{domain}\0{value}".encode("utf-8")
    return hmac.new(key.encode("utf-8"), message, hashlib.sha256).hexdigest()


def canonical_hmac_hex(key: str, domain: str, *parts: str) -> str:
    """HMAC-SHA256 over NUL-joined, domain-separated canonical parts."""

    message = "\0".join((domain, *parts)).encode("utf-8")
    return hmac.new(key.encode("utf-8"), message, hashlib.sha256).hexdigest()


def generate_user_code() -> str:
    normalized = "".join(
        USER_CODE_ALPHABET[secrets.randbelow(len(USER_CODE_ALPHABET))]
        for _ in range(USER_CODE_LENGTH)
    )
    return f"{normalized[0:4]}-{normalized[4:8]}-{normalized[8:12]}"


def normalize_user_code(user_code: str) -> str | None:
    if not isinstance(user_code, str):
        return None
    normalized: list[str] = []
    for character in user_code:
        if character.isspace() or character == "-":
            continue
        if character in ("O", "o"):
            canonical = "0"
        elif character in ("I", "i", "L", "l"):
            canonical = "1"
        else:
            canonical = character.upper()
        if canonical not in USER_CODE_ALPHABET:
            return None
        normalized.append(canonical)
        if len(normalized) > USER_CODE_LENGTH:
            return None
    if len(normalized) != USER_CODE_LENGTH:
        return None
    return "".join(normalized)


def format_user_code(user_code: str) -> str | None:
    normalized = normalize_user_code(user_code)
    if normalized is None:
        return None
    return f"{normalized[0:4]}-{normalized[4:8]}-{normalized[8:12]}"


def _random_bearer(prefix: str) -> str:
    payload = base64.urlsafe_b64encode(secrets.token_bytes(SECRET_BYTES)).decode("ascii")
    return prefix + payload.rstrip("=")


def generate_poll_secret() -> str:
    return _random_bearer(POLL_SECRET_PREFIX)


def generate_device_bearer() -> str:
    return _random_bearer(DEVICE_BEARER_PREFIX)


def _valid_random_bearer(bearer: object, prefix: str) -> bool:
    if not isinstance(bearer, str) or not bearer.startswith(prefix):
        return False
    payload = bearer[len(prefix) :]
    if len(payload) != ENCODED_SECRET_BYTESIZE:
        return False
    if payload[-1] not in _BASE64URL_FINAL_CHARS:
        return False
    return all(character in _BASE64URL_CHARS for character in payload)


def valid_poll_secret(poll_secret: object) -> bool:
    return _valid_random_bearer(poll_secret, POLL_SECRET_PREFIX)


def valid_device_bearer(device_bearer: object) -> bool:
    return _valid_random_bearer(device_bearer, DEVICE_BEARER_PREFIX)


def user_code_digest(key: str, user_code: str) -> str | None:
    normalized = normalize_user_code(user_code)
    if normalized is None:
        return None
    return domain_hmac_hex(key, USER_CODE_DIGEST_DOMAIN, normalized)


def poll_secret_digest(key: str, poll_secret: str) -> str | None:
    if not valid_poll_secret(poll_secret):
        return None
    return domain_hmac_hex(key, POLL_SECRET_DIGEST_DOMAIN, poll_secret)


def device_bearer_digest(device_bearer: str) -> str:
    return sha256_hex(device_bearer)


def valid_device_bearer_digest(digest: object) -> bool:
    if not isinstance(digest, str) or len(digest) != SHA256_HEX_BYTESIZE:
        return False
    return all(character in _SHA256_HEX_CHARS for character in digest)


def valid_device_bearer_matches(device_bearer: str, expected_digest: str) -> bool:
    if not valid_device_bearer(device_bearer):
        return False
    if not valid_device_bearer_digest(expected_digest):
        return False
    return constant_time_compare(device_bearer_digest(device_bearer), expected_digest)


def account_display(account: str) -> str:
    """Mask email-shaped account identifiers; leave labels intact."""

    value = account.strip()
    parts = value.split("@")
    if len(parts) != 2:
        return value
    local, domain = parts
    if not local or not domain:
        return value
    visible_length = min(len(local), 2)
    return f"{local[:visible_length]}…@{domain}"


def authorization_bearer_digest(authorization: str | None) -> str | None:
    """Parse an RFC 6750-style Bearer header and return the device digest."""

    if not isinstance(authorization, str):
        return None
    parts = authorization.split(" ", 1)
    if len(parts) != 2:
        return None
    if parts[0].lower() != "bearer":
        return None
    bearer = parts[1]
    if not valid_device_bearer(bearer):
        return None
    return device_bearer_digest(bearer)
