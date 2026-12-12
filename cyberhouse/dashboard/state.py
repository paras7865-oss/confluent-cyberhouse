"""Thread-safe in-memory picture of the entities, for the dashboard.

One `BoardState` is shared by the feed thread (the Kafka consumer or the mock), which writes to it,
and the websocket loop, which reads `snapshot()`. Every access takes one lock; the writers are tiny.

The board is a kill chain: one row per entity, one mark per signal, placed under the attack stage
the agent named. A signal the agent has not answered yet is a mark with no decision.

The two pipeline panels unlock on their first record: `entity_signals` does not exist until
`uv run pipeline` has run, and `security_actions` has nothing until the agent answers.

`connection_error` carries the reason the feed is not flowing, so `live: false` never comes
without a cause someone can read.
"""

from __future__ import annotations

import threading
import time
from collections import deque

MAX_SIGNALS = 30
MAX_ACTIONS = 40
MAX_MARKS = 24  # marks kept per entity on the board
RATE_WINDOW_SEC = 5
DECISIONS = ("IGNORE", "WATCH", "ESCALATE_SOC", "RECOMMEND_CONTAIN")
SOURCES = ("raw_paloalto", "raw_cisco", "raw_identity")
PROFILE_FIELDS = ("entity_type", "display_name", "department", "criticality", "privileged", "usual_countries",
                  "known_devices", "expected_behaviour")


class BoardState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self._profiles: dict[str, dict] = {}
            self._marks: dict[str, dict[tuple, dict]] = {}
            self._worst: dict[str, str] = {}
            self._signals: deque[dict] = deque(maxlen=MAX_SIGNALS)
            self._actions: deque[dict] = deque(maxlen=MAX_ACTIONS)
            self._tally = dict.fromkeys(DECISIONS, 0)
            self._source_total = dict.fromkeys(SOURCES, 0)
            self._source_recent: dict[str, deque[float]] = {source: deque() for source in SOURCES}
            self._clock = ""
            self.seen_signals = False
            self.seen_actions = False
            self._last_msg_ts = 0.0
            self._connection_error: dict | None = None

    # --- errors -------------------------------------------------------------

    def record_error(self, code: str, detail: str) -> None:
        with self._lock:
            self._connection_error = {"code": code, "detail": detail, "ts": time.time()}

    def clear_error(self) -> None:
        """Records are arriving again, so drop the published error."""
        with self._lock:
            self._connection_error = None

    # --- writers, one per kind of topic ---------------------------------------

    def update_profile(self, record: dict) -> None:
        entity = record.get("entity_id")
        if not entity:
            return
        with self._lock:
            self._profiles[entity] = {field: record.get(field) for field in PROFILE_FIELDS}
            self._last_msg_ts = time.time()

    def count_event(self, source: str, record: dict) -> None:
        """A raw log arrived: only its source and its clock are kept."""
        if source not in self._source_total:
            return
        now = time.time()
        with self._lock:
            self._source_total[source] += 1
            self._source_recent[source].append(now)
            if record.get("office_clock"):
                self._clock = max(self._clock, record["office_clock"])
            self._last_msg_ts = now

    def _mark(self, record: dict) -> dict | None:
        entity = record.get("entity_id")
        if not entity:
            return None
        marks = self._marks.setdefault(entity, {})
        key = (record.get("office_clock"), record.get("signals"))
        mark = marks.setdefault(key, {"office_clock": key[0], "signals": key[1], "decision": None, "attack_stage": None})
        while len(marks) > MAX_MARKS:
            del marks[next(iter(marks))]
        return mark

    def add_signal(self, record: dict) -> None:
        entity = record.get("entity_id")
        with self._lock:
            self._signals.append(record)
            self._mark(record)
            # A signal carries the profile, so the board fills in even if the profile topic cannot be read.
            if entity and entity not in self._profiles and record.get("display_name"):
                self._profiles[entity] = {field: record.get(field) for field in PROFILE_FIELDS}
            self.seen_signals = True
            self._last_msg_ts = time.time()

    def add_action(self, record: dict) -> None:
        entity = record.get("entity_id")
        decision = record.get("decision")
        with self._lock:
            self._actions.append(record)
            mark = self._mark(record)
            if mark is not None:
                mark["decision"] = decision
                mark["attack_stage"] = record.get("attack_stage")
            if decision in self._tally:
                self._tally[decision] += 1
                worst = self._worst.get(entity)
                if entity and (worst is None or DECISIONS.index(decision) > DECISIONS.index(worst)):
                    self._worst[entity] = decision
            self.seen_actions = True
            self._last_msg_ts = time.time()

    # --- reader -------------------------------------------------------------

    def snapshot(self) -> dict:
        """A JSON-serializable view (serialize with default=str: Avro timestamps are datetimes)."""
        now = time.time()
        with self._lock:
            sources = {}
            for source in SOURCES:
                recent = self._source_recent[source]
                while recent and recent[0] < now - RATE_WINDOW_SEC:
                    recent.popleft()
                sources[source] = {"total": self._source_total[source], "per_second": round(len(recent) / RATE_WINDOW_SEC, 1)}
            entities = [
                {
                    "entity_id": entity,
                    "profile": self._profiles.get(entity),
                    "worst_decision": self._worst.get(entity),
                    "marks": list(self._marks.get(entity, {}).values()),
                }
                for entity in sorted(set(self._profiles) | set(self._marks), key=lambda e: (e[0].isdigit(), e))
            ]
            return {
                "office_clock": self._clock,
                "sources": sources,
                "entities": entities,
                "signals": list(reversed(self._signals)),
                "actions": list(reversed(self._actions)),
                "tally": dict(self._tally),
                "reveal": {"signals": self.seen_signals, "actions": self.seen_actions},
                "live": (now - self._last_msg_ts) < 10 if self._last_msg_ts else False,
                "connection_error": self._connection_error,
                "ts": now,
            }
