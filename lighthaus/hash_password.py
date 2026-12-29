"""Generate a LIGHTHAUS_ADMIN_PASSWORD_HASH value.

Usage::

    python3 -m lighthaus.hash_password

The password is read interactively (or one line from stdin when not attached
to a terminal) and is never echoed or logged.
"""

from __future__ import annotations

import getpass
import sys

from .passwords import hash_password

MIN_ADMIN_PASSWORD_LENGTH = 12


def _read_password() -> str:
    if sys.stdin.isatty():
        first = getpass.getpass("Lighthaus admin password: ")
        second = getpass.getpass("Repeat password: ")
        if first != second:
            raise SystemExit("Passwords do not match.")
        return first
    return sys.stdin.readline().rstrip("\n")


def main() -> int:
    password = _read_password()
    if len(password) < MIN_ADMIN_PASSWORD_LENGTH:
        print(
            f"Password must be at least {MIN_ADMIN_PASSWORD_LENGTH} characters.",
            file=sys.stderr,
        )
        return 2
    print(hash_password(password))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
