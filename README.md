# Lighthaus

Lighthaus is the compatibility service between the Light Phone III Lightious app and a
self-hosted TubeHaus server. It serves the original `/api/lightious/v1` contract and the
`/lightious` companion; TubeHaus stays stock and does all YouTube extraction, WARP egress
and bgutil PO-token work.

Status: **foundation implemented** — configuration, SQLite schema, crypto, TubeHaus client,
device pairing and `/sync` exist in code; the service is not deployed and later tickets add
the companion, library/device routes and signed media. See [`docs/plan.md`](docs/plan.md).

`python3 -m lighthaus` starts the process with configuration validated fail-closed from
`LIGHTHAUS_*` environment variables (see `lighthaus/config.py`); `python3 -m lighthaus
--check-config` validates the environment without binding a socket, and
`python3 -m lighthaus.hash_password` generates the scrypt admin hash.
