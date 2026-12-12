"""FastAPI app for the dashboard: the static page, a websocket of snapshots, and /healthz.

The server only streams `BoardState.snapshot()` about four times a second; the page does the drawing.
`GET /healthz` answers the one question an empty board raises: is the feed flowing, and if not, why.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from cyberhouse.dashboard.state import BoardState

STATIC_DIR = Path(__file__).parent / "static"
PUSH_INTERVAL_SEC = 0.25
NO_CACHE = {"Cache-Control": "no-cache, no-store, must-revalidate"}


class NoCacheStaticFiles(StaticFiles):
    """Always send the current file: a local single-user tool should never show a stale script."""

    def is_not_modified(self, response_headers, request_headers) -> bool:
        return False

    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        response.headers.update(NO_CACHE)
        return response


def create_app(state: BoardState, mock: bool = False) -> FastAPI:
    app = FastAPI(title="Cyberhouse")
    app.mount("/static", NoCacheStaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/")
    async def index() -> HTMLResponse:
        return HTMLResponse((STATIC_DIR / "index.html").read_text(encoding="utf-8"), headers=NO_CACHE)

    @app.get("/healthz")
    async def healthz() -> dict:
        snap = state.snapshot()
        return {
            "status": "ok",
            "mock": mock,
            "live": snap["live"],
            "office_clock": snap["office_clock"],
            "entities": len(snap["entities"]),
            "sources": snap["sources"],
            "reveal": snap["reveal"],
            "connection_error": snap["connection_error"],
        }

    @app.websocket("/ws")
    async def ws(socket: WebSocket) -> None:
        await socket.accept()
        try:
            while True:
                snap = state.snapshot()
                snap["mock"] = mock
                # default=str: Avro-decoded timestamps are datetimes.
                await socket.send_text(json.dumps(snap, separators=(",", ":"), default=str))
                await asyncio.sleep(PUSH_INTERVAL_SEC)
        except WebSocketDisconnect:
            pass
        except (RuntimeError, ConnectionError):
            with contextlib.suppress(Exception):
                await socket.close()

    return app
