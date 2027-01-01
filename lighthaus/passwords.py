"""Administrator password hashing for Lighthaus (scrypt only, stdlib)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_SALT_BYTES = 16
MIN_SCRYPT_N = 16384
# 65536 is the largest power of two OpenSSL's 64 MiB scrypt budget can hold
# even at r=8, p=1; _scrypt_memory_cost enforces the actual combination.
MAX_SCRYPT_N = 1 << 16
MIN_SCRYPT_R = 8
MIN_SCRYPT_P = 1
MAX_SCRYPT_P = 16
MIN_SALT_BYTES = 16
MIN_HASH_BYTES = 32
# Both hash generation and verification run with this memory ceiling, so the
# parser rejects any parameter set that could not be verified.
SCRYPT_MAXMEM = 64 * 1024 * 1024


def _scrypt_memory_cost(n: int, r: int, p: int) -> int:
    """OpenSSL's scrypt memory budget: 128*r*(N+p+2)."""
    return 128 * r * (n + p + 2)


class ScryptHashError(ValueError):
    """Raised when an encoded administrator password hash is malformed or weak."""


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(text: str) -> bytes:
    if not text:
        raise ScryptHashError("empty base64 field")
    padding = "=" * (-len(text) % 4)
    try:
        return base64.b64decode(text + padding, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ScryptHashError("invalid base64 field") from exc


def hash_password(password: str, *, salt: bytes | None = None) -> str:
    if not isinstance(password, str) or password == "":
        raise ValueError("password must not be empty")
    if salt is None:
        salt = os.urandom(SCRYPT_SALT_BYTES)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
        maxmem=SCRYPT_MAXMEM,
    )
    return (
        f"scrypt$n={SCRYPT_N},r={SCRYPT_R},p={SCRYPT_P}$"
        f"{_b64encode(salt)}${_b64encode(digest)}"
    )


def parse_scrypt_hash(encoded: str) -> tuple[int, int, int, bytes, bytes]:
    """Parse and validate an encoded scrypt hash.

    Accepted forms (all use scrypt with strong-enough parameters):

    - ``scrypt$n=16384,r=8,p=1$<salt>$<hash>`` (the canonical Lighthaus form)
    - ``scrypt$ln=14,r=8,p=1$<salt>$<hash>`` (log2 cost form)
    - ``scrypt$16384$8$1$<salt>$<hash>`` (positional n/r/p form)

    Salt and hash are unpadded URL-safe base64. Every malformed input raises
    ``ScryptHashError``; callers never see a bare ``ValueError``.
    """

    if not isinstance(encoded, str):
        raise ScryptHashError("hash must be a string")
    value = encoded.strip()
    if value != encoded or not value:
        raise ScryptHashError("hash must not be empty or padded with whitespace")
    parts = value.split("$")
    if parts[0] != "scrypt" or len(parts) < 4:
        raise ScryptHashError("unsupported hash format")

    if len(parts) == 4:
        _, params, salt_text, hash_text = parts
    elif len(parts) == 6:
        _, n_text, r_text, p_text, salt_text, hash_text = parts
        params = f"n={n_text},r={r_text},p={p_text}"
    else:
        raise ScryptHashError("unsupported hash format")

    n = r = p = None
    seen: set[str] = set()
    for item in params.split(","):
        if "=" not in item:
            raise ScryptHashError("malformed scrypt parameters")
        key, raw = item.split("=", 1)
        if key not in {"n", "r", "p", "ln"}:
            raise ScryptHashError("unsupported scrypt parameter")
        # ASCII digits only: str.isdigit() accepts superscripts and other
        # Unicode numerals, and int() rejects very long digit strings.
        if not raw.isascii() or not raw.isdigit() or len(raw) > 10:
            raise ScryptHashError("malformed scrypt parameters")
        bucket = "n" if key == "ln" else key
        if bucket in seen:
            raise ScryptHashError("duplicate scrypt parameter")
        seen.add(bucket)
        number = int(raw)
        if key == "n":
            n = number
        elif key == "r":
            r = number
        elif key == "p":
            p = number
        else:
            if number < 1 or number > 24:
                raise ScryptHashError("weak scrypt parameters")
            n = 1 << number

    if n is None or r is None or p is None:
        raise ScryptHashError("missing scrypt parameters")
    if n < MIN_SCRYPT_N or n > MAX_SCRYPT_N or (n & (n - 1)) != 0:
        raise ScryptHashError("weak scrypt parameters")
    if r < MIN_SCRYPT_R or r > 64:
        raise ScryptHashError("weak scrypt parameters")
    if p < MIN_SCRYPT_P or p > MAX_SCRYPT_P:
        raise ScryptHashError("weak scrypt parameters")
    if _scrypt_memory_cost(n, r, p) > SCRYPT_MAXMEM:
        raise ScryptHashError("scrypt parameters exceed the memory budget")

    salt = _b64decode(salt_text)
    digest = _b64decode(hash_text)
    if len(salt) < MIN_SALT_BYTES or len(salt) > 64:
        raise ScryptHashError("weak salt")
    if len(digest) < MIN_HASH_BYTES or len(digest) > 64:
        raise ScryptHashError("weak hash output")
    return n, r, p, salt, digest


def validate_scrypt_hash(encoded: str) -> None:
    parse_scrypt_hash(encoded)


def verify_password(password: str, encoded: str) -> bool:
    try:
        n, r, p, salt, expected = parse_scrypt_hash(encoded)
    except ScryptHashError:
        return False
    if not isinstance(password, str):
        return False
    try:
        candidate = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
            maxmem=SCRYPT_MAXMEM,
        )
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(candidate, expected)
