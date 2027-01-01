"""Entrypoint: python3 -m lighthaus."""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sqlite3
import sys
import threading

from .config import Config, ConfigError
from .db import Database, DatabaseError
from .http_app import LighthausApp, LighthausHTTPServer
from .tubehaus import TubeHausClient


def build_server(config: Config, *, tubehaus: TubeHausClient | None = None):
    database = Database(config.db_path)
    database.migrate()
    client = tubehaus or TubeHausClient(
        config.tubehaus_url, timeout=config.tubehaus_timeout_seconds
    )
    app = LighthausApp(config, database, tubehaus=client)
    server = LighthausHTTPServer((config.bind, config.port), app)
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m lighthaus")
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="validate configuration and exit without binding a socket",
    )
    args = parser.parse_args(argv)

    try:
        config = Config.from_env(os.environ)
    except ConfigError as exc:
        print(f"Lighthaus configuration error: {exc}", file=sys.stderr)
        return 2

    if args.check_config:
        print("Lighthaus configuration is valid.")
        return 0

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    try:
        server = build_server(config)
    except (DatabaseError, sqlite3.Error) as exc:
        print("Lighthaus database error: could not prepare the state database.", file=sys.stderr)
        return 2
    except OSError as exc:
        print("Lighthaus could not bind its listening address.", file=sys.stderr)
        return 2

    stop_event = threading.Event()

    def request_stop(signum, frame):  # noqa: ARG001
        stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, request_stop)
        except (ValueError, OSError):
            pass

    print(
        f"Lighthaus listening on {config.bind}:{config.port} "
        f"(state dir {config.state_dir})",
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
