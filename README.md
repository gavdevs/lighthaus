# Lighthaus

Lighthaus is the compatibility service between the Light Phone III Lightious app and a
self-hosted TubeHaus server. It serves the original `/api/lightious/v1` contract and the
`/lightious` companion; TubeHaus stays stock and does all YouTube extraction, WARP egress
and bgutil PO-token work.

Status: **foundation implemented** — configuration, SQLite schema, crypto, TubeHaus client,
device pairing and `/sync` are in place; later tickets add the companion, library/device
routes and signed media. See [`docs/plan.md`](docs/plan.md).

## Running

Runtime is Python 3.12 standard library only. Configuration comes from the environment
and is validated fail-closed at startup; secret values are never logged.

| Variable | Meaning |
| --- | --- |
| `LIGHTHAUS_TUBEHAUS_URL` | Base URL of the TubeHaus upstream (required) |
| `LIGHTHAUS_STATE_DIR` | Directory holding `lighthaus.db` (required) |
| `LIGHTHAUS_HMAC_KEY` | At least 32 bytes of random secret (required) |
| `LIGHTHAUS_ADMIN_PASSWORD_HASH` | scrypt hash from `python3 -m lighthaus.hash_password` (required) |
| `LIGHTHAUS_ACCOUNT_LABEL` | Account label shown by `/sync` (default `Lightious`) |
| `LIGHTHAUS_BIND` | Listen address (default `0.0.0.0`) |
| `LIGHTHAUS_PORT` | Listen port (default `8096`) |
| `LIGHTHAUS_PUBLIC_URL` | Public base URL used for the pairing verification link |

Start the service with `python3 -m lighthaus` (or `python3 -m lighthaus --check-config`
to validate the environment without binding a socket).
