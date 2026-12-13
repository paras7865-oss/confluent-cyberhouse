"""FastAPI app for the dashboard: the static page, a websocket of snapshots, /healthz, and one write.

The server streams `BoardState.snapshot()` about four times a second; the page does the drawing.
`GET /healthz` answers the one question an empty page raises: is the feed flowing, and if not, why.
`POST /api/threat-intel` adds an address to the `threat_intel` table. It is the only thing the page
can change, and it changes the agent's context, not the agent's decision.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import time
from collections.abc import Callable
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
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


class IntelRow(BaseModel):
    indicator: str
    category: str = "address reported by an analyst during an incident"
    note: str = ""


def create_app(
    state: BoardState, mock: bool = False, source: str = "lightning", activity_lookup: Callable[[str], list[dict]] | None = None
) -> FastAPI:
    """`source` names the feed for the page: lightning, kafka or mock.

    `activity_lookup` answers "this entity's numbers per window" for the detail panel. With the
    Lightning feed it is a key lookup on the `entity_features` Lightning Table; otherwise the state
    answers from what the feed delivered.
    """
    source = "mock" if mock else source
    lookup = activity_lookup or state.activity
    app = FastAPI(title="Confluent Cyberhouse")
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
            "source": source,
            "office_clock": snap["office_clock"],
            "funnel": snap["funnel"],
            "tally": snap["tally"],
            "incidents": len(snap["incidents"]),
            "missing_tables": snap["missing_tables"],
            "connection_error": snap["connection_error"],
        }

    @app.get("/api/entity/{entity_id}/activity")
    async def entity_activity(entity_id: str) -> JSONResponse:
        if not state.knows(entity_id):  # also what keeps the id safe to put in a query
            return JSONResponse({"error": "No such entity."}, status_code=404)
        started = time.perf_counter()
        try:
            rows = await asyncio.to_thread(lookup, entity_id)
        except Exception as error:  # noqa: BLE001 - the panel shows the reason
            return JSONResponse({"error": str(error)}, status_code=502)
        return JSONResponse(
            {
                "entity_id": entity_id,
                "rows": sorted(rows, key=lambda row: str(row.get("office_clock"))),
                "millis": round((time.perf_counter() - started) * 1000),
                "served_by": "lightning" if activity_lookup is not None else source,
            }
        )

    @app.post("/api/threat-intel")
    async def add_threat_intel(row: IntelRow) -> JSONResponse:
        try:
            indicator = str(ipaddress.ip_address(row.indicator.strip()))
        except ValueError:
            return JSONResponse({"error": "That is not an IP address."}, status_code=400)
        record = {"indicator": indicator, "category": row.category.strip()[:80] or IntelRow.model_fields["category"].default,
                  "note": row.note.strip()[:200], "added_by": "analyst (dashboard)"}
        if not mock:
            from cyberhouse import intel

            try:
                await asyncio.to_thread(intel.add, indicator, record["category"], record["note"], record["added_by"])
            except (Exception, SystemExit) as error:  # noqa: BLE001 - the page shows the reason
                return JSONResponse({"error": f"Could not write to threat_intel: {error}"}, status_code=502)
        state.update_intel(record)  # show it at once; the Lightning poll confirms it
        return JSONResponse(record)

    @app.websocket("/ws")
    async def ws(socket: WebSocket) -> None:
        await socket.accept()
        try:
            while True:
                snap = state.snapshot()
                snap["mock"] = mock
                snap["source"] = source
                # default=str: Avro-decoded timestamps are datetimes.
                await socket.send_text(json.dumps(snap, separators=(",", ":"), default=str))
                await asyncio.sleep(PUSH_INTERVAL_SEC)
        except WebSocketDisconnect:
            pass
        except (RuntimeError, ConnectionError):
            with contextlib.suppress(Exception):
                await socket.close()

    return app
