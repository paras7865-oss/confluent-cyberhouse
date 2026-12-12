"""Lightning Tables -> BoardState feed: the dashboard as an app served by the Streamhouse.

Every number on the page comes from a Lightning Table query. No Kafka consumer, no database beside
the cluster: the tables Flink writes are the tables the page reads.

  security_actions, entity_signals   every 2 seconds   the incidents and what Flink flagged
  entity_features                    every 4 seconds   logs analysed so far, and the office clock
  entity_profile, threat_intel       every 10 seconds  who the entities are, and the known bad addresses

Queries share one rate limit with the agent's lookups, which is why the slower tables are polled
less often. A topic with no Lightning Table yet answers 404; those are listed on the page
("Enable a Lightning Table on ..."), not treated as a fault.
"""

from __future__ import annotations

import logging
import time

from cyberhouse.dashboard.state import BoardState
from cyberhouse.lightning import LightningClient, LightningError

logger = logging.getLogger("dashboard.lightning")

TICK_SEC = 2
# (state field, topic, query, poll every N ticks)
POLLS = (
    ("actions", "security_actions", "SELECT * FROM `security_actions`", 1),
    ("signals", "entity_signals", "SELECT * FROM `entity_signals`", 1),
    ("features", "entity_features", "SELECT entity_id, office_clock, events FROM `entity_features`", 2),
    ("profiles", "entity_profile", "SELECT * FROM `entity_profile`", 5),
    ("intel", "threat_intel", "SELECT * FROM `threat_intel`", 5),
)


ACTIVITY_SQL = (
    "SELECT office_clock, events, mb_out_external, expected_max_mb_out, download_mb, login_failures, denied_connections "
    "FROM `entity_features` WHERE entity_id = '{entity_id}'"
)


def activity_lookup(client):
    """A key lookup on the entity_features Lightning Table: one entity's windows, for the detail panel.

    The caller has checked `entity_id` against the known profiles, so it is safe to place in the query.
    """
    return lambda entity_id: client.query(ACTIVITY_SQL.format(entity_id=entity_id.replace("'", "''")))


def apply(state: BoardState, field: str, rows: list[dict]) -> None:
    if field == "features":
        clocks = [row["office_clock"] for row in rows if row.get("office_clock")]
        state.replace(logs=sum(int(row.get("events") or 0) for row in rows), clock=max(clocks, default=""))
    else:
        state.replace(**{field: rows})


def poll_once(state: BoardState, client, tick: int, missing: set[str]) -> None:
    """One round of queries. `client` needs only a `query(sql)` method, which is what the tests pass."""
    failure = None
    for field, topic, sql, every in POLLS:
        if tick % every:
            continue
        try:
            rows = client.query(sql)
        except LightningError as error:
            if error.not_enabled:
                missing.add(topic)
            else:
                failure = (f"LIGHTNING_HTTP_{error.status}" if error.status else "LIGHTNING_UNREACHABLE", f"{topic}: {error}")
            continue
        missing.discard(topic)
        apply(state, field, rows)
    state.set_missing(sorted(missing))
    if failure:
        state.record_error(*failure)
    else:
        state.clear_error()


def run_lightning(state: BoardState, stop) -> None:
    """Poll the Lightning Tables until `stop` is set."""
    try:
        client = LightningClient.from_env()
    except SystemExit as exc:
        # On a daemon thread a SystemExit vanishes silently, leaving an empty page and no reason.
        logger.error("%s", exc)
        state.record_error("SETTINGS_MISSING", str(exc))
        return
    except LightningError as exc:
        logger.error("%s", exc)
        state.record_error("SETTINGS_INVALID", str(exc))
        return
    logger.info("Reading Lightning Tables at %s", client.url)
    missing: set[str] = set()
    warned = ""
    tick = 0
    while not stop.is_set():
        started = time.time()
        poll_once(state, client, tick, missing)
        error = state.snapshot()["connection_error"]
        if error and error["detail"] != warned:
            warned = error["detail"]
            logger.warning("%s", warned)
        tick += 1
        stop.wait(max(0.0, TICK_SEC - (time.time() - started)))
