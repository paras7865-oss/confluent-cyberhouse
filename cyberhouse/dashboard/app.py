"""``dashboard`` — the incidents the agent found, served live from Lightning Tables.

  uv run dashboard                  # live: every number is a Lightning Table query
  uv run dashboard --source kafka   # fallback: consume the topics directly
  uv run dashboard --mock           # offline demo: no cluster, no keys
  uv run dashboard --port 8010      # another port (default 8004)

Starts a local web server and opens a browser. It only reads, apart from one button that adds an
address to the `threat_intel` table. Stop with Ctrl-C.

The default feed needs Lightning Tables enabled on entity_profile, threat_intel, entity_features,
entity_signals and security_actions (Console -> Topics -> + Enable). Any that are missing are
named on the page. If the page stays empty, the reason is printed here, shown on the page and
served at /healthz.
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
    parser = argparse.ArgumentParser(description="Confluent Cyberhouse live dashboard")
    parser.add_argument("--mock", action="store_true", help="Offline demo feed: no cluster, no keys")
    parser.add_argument("--source", choices=("lightning", "kafka"), default="lightning",
                        help="Live feed: Lightning Table queries (default) or a Kafka consumer")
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
    lookup = None
    if args.mock:
        from cyberhouse.dashboard.mock import run_mock

        feed = threading.Thread(target=run_mock, args=(state, stop), daemon=True)
    elif args.source == "kafka":
        from cyberhouse.dashboard.consumer import run_consumer

        feed = threading.Thread(target=run_consumer, args=(state, stop), daemon=True)
    else:
        from cyberhouse.dashboard.lightning_feed import activity_lookup, run_lightning
        from cyberhouse.lightning import LightningClient, LightningError

        feed = threading.Thread(target=run_lightning, args=(state, stop), daemon=True)
        try:
            lookup = activity_lookup(LightningClient.from_env())  # its own client: the poller's is used on another thread
        except (SystemExit, LightningError):
            pass  # run_lightning reports the missing settings on the page
    feed.start()

    url = f"http://localhost:{args.port}"
    logger.info("Confluent Cyberhouse dashboard at %s  (Ctrl-C to stop)  [%s feed]", url, "mock" if args.mock else args.source)
    if not args.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        uvicorn.run(create_app(state, mock=args.mock, source=args.source, activity_lookup=lookup), host=HOST, port=args.port, log_level="warning")
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()


if __name__ == "__main__":
    main()
