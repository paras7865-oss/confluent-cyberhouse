"""``dashboard`` — a live kill-chain board: the log feeds, what Flink flagged and what the agent decided.

  uv run dashboard               # live, with the keys `uv run deploy` wrote to .env
  uv run dashboard --mock        # offline demo: no Kafka, no keys
  uv run dashboard --port 8010   # another port (default 8004)

Starts a local web server and opens a browser. It only consumes, with its own consumer group, so
it never touches your Flink compute pool. Stop with Ctrl-C.

If the board stays empty, the reason is printed here, shown on the page and served at /healthz.
`--verbose` also shows the errors that are kept quiet on purpose (the pipeline topics not existing
before `uv run pipeline` is normal, not a fault).
"""

from __future__ import annotations

import argparse
import errno
import logging
import socket
import sys
import threading
import webbrowser

import uvicorn

from cyberhouse.dashboard.server import create_app
from cyberhouse.dashboard.state import BoardState

HOST = "127.0.0.1"
DEFAULT_PORT = 8004
logger = logging.getLogger("dashboard")


def ensure_port_free(port: int) -> None:
    """Exit before starting if something already listens on the port: it would keep serving a stale board."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if sys.platform != "win32":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # as uvicorn does, so TIME_WAIT does not count
        try:
            sock.bind((HOST, port))
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE or sys.platform == "win32":
                sys.exit(f"Port {port} is already in use, probably by an earlier dashboard. Stop it, or use --port.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Cyberhouse live dashboard")
    parser.add_argument("--mock", action="store_true", help="Offline demo feed: no Kafka, no keys")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Local port (default {DEFAULT_PORT})")
    parser.add_argument("--no-browser", action="store_true", help="Do not open a browser")
    parser.add_argument("-v", "--verbose", action="store_true", help="Also log the errors kept quiet on purpose")
    args = parser.parse_args()

    ensure_port_free(args.port)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s"
    )

    state = BoardState()
    stop = threading.Event()
    if args.mock:
        from cyberhouse.dashboard.mock import run_mock

        feed = threading.Thread(target=run_mock, args=(state, stop), daemon=True)
    else:
        from cyberhouse.dashboard.consumer import run_consumer

        feed = threading.Thread(target=run_consumer, args=(state, stop), daemon=True)
    feed.start()

    url = f"http://localhost:{args.port}"
    logger.info("Cyberhouse dashboard at %s  (Ctrl-C to stop)%s", url, "  [mock feed]" if args.mock else "")
    if not args.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        uvicorn.run(create_app(state, mock=args.mock), host=HOST, port=args.port, log_level="warning")
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()


if __name__ == "__main__":
    main()
