"""Thread-safe in-memory picture of the incidents, for the dashboard.

One `BoardState` is shared by the feed thread, which writes to it, and the websocket loop, which
reads `snapshot()`. Three feeds can fill it:

  - the Lightning Tables poller (the default): it re-reads whole tables, so it calls `replace()`;
  - the Kafka consumer (`--source kafka`) and the offline mock: they deliver one record at a time,
    so they call `add_signal`, `add_action`, `update_profile`, `update_intel` and `count_event`.

Signals and decisions are keyed by (entity, time, signals), so delivering a row twice changes nothing.

The snapshot is shaped for the page. Every entity gets a status for the estate grid (quiet,
explained, flagged, watch, escalate, contain). An incident is an entity with at least one decision
that is not IGNORE, shown as the chain of steps that led there.

`activity()` is one entity's numbers per window, for the chart in the detail panel. The Kafka and
mock feeds fill it; with the Lightning feed the server asks Lightning for it instead, by key.
"""

from __future__ import annotations

import threading
import time

DECISIONS = ("IGNORE", "WATCH", "ESCALATE_SOC", "RECOMMEND_CONTAIN")
SOURCES = ("raw_paloalto", "raw_cisco", "raw_identity")
PROFILE_FIELDS = ("entity_type", "display_name", "department", "criticality", "privileged", "usual_countries",
                  "known_devices", "expected_behaviour")
INTEL_FIELDS = ("indicator", "category", "note", "added_by")
MAX_IGNORED = 40
MAX_ACTIVITY_WINDOWS = 80
ACTIVITY_FIELDS = ("office_clock", "events", "mb_out_external", "expected_max_mb_out", "download_mb", "login_failures",
                   "denied_connections")
STATUS = {"WATCH": "watch", "ESCALATE_SOC": "escalate", "RECOMMEND_CONTAIN": "contain"}


def _minutes(clock: str | None) -> int | None:
    try:
        hours, mins = str(clock).split(":")
        return int(hours) * 60 + int(mins)
    except (ValueError, AttributeError):
        return None


def _gb(megabytes) -> str:
    return f"{float(megabytes) / 1000:.1f} GB"


def describe(names: str | None, signal: dict | None) -> list[str]:
    """Plain words for one flagged window: what happened, with its numbers.

    `signal` is the entity_signals row, which carries the numbers. Without it (the decision arrived
    first) the signal names are tidied up and used as they are.
    """
    parts = [name for name in str(names or "").split(", ") if name]
    if not signal:
        return [name.replace("_", " ").lower() for name in parts]
    get = signal.get
    destination = get("top_external_dst") or "external addresses"
    words = {
        "FAILED_LOGINS": f"{get('login_failures')} failed logins",
        "MFA_FATIGUE": f"{get('mfa_denied')} MFA prompts denied",
        "NEW_COUNTRY": f"login from {get('login_country')}",
        "NEW_DEVICE": f"unknown device {get('login_device')}",
        "API_KEY_CREATED": "new API key created",
        "ROLE_GRANTED": "admin role granted",
        "AUDIT_LOGGING_DISABLED": "audit logging switched off",
        "BULK_DOWNLOAD": f"{_gb(get('download_mb') or 0)} downloaded",
        "PORT_SCAN": f"{get('distinct_dst_ports')} ports scanned",
        "LATERAL_FANOUT": f"{get('distinct_internal_dsts')} internal hosts tried",
        "OUTBOUND_SPIKE": f"sudden jump: {_gb(get('mb_out_external') or 0)} sent to {destination}",
        "HIGH_OUTBOUND": f"{_gb(get('mb_out_external') or 0)} sent to {destination}",
        "THREAT_HIT": "firewall threat signature hit",
    }
    if "OUTBOUND_SPIKE" in parts and "HIGH_OUTBOUND" in parts:
        parts.remove("HIGH_OUTBOUND")  # one sentence for the same megabytes
    return [words.get(name, name.replace("_", " ").lower()) for name in parts]


class BoardState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self._profiles: dict[str, dict] = {}
            self._intel: dict[str, dict] = {}
            self._signals: dict[tuple, dict] = {}
            self._actions: dict[tuple, dict] = {}
            self._activity: dict[str, dict[str, dict]] = {}
            self._logs = 0
            self._clock = ""
            self._missing: list[str] = []
            self._last_msg_ts = 0.0
            self._connection_error: dict | None = None

    # --- errors -------------------------------------------------------------

    def record_error(self, code: str, detail: str) -> None:
        with self._lock:
            self._connection_error = {"code": code, "detail": detail, "ts": time.time()}

    def clear_error(self) -> None:
        with self._lock:
            self._connection_error = None

    def set_missing(self, tables: list[str]) -> None:
        """Topics the Lightning poller could not read because no Lightning Table is enabled on them."""
        with self._lock:
            self._missing = sorted(tables)

    # --- writers -------------------------------------------------------------

    @staticmethod
    def _key(record: dict) -> tuple | None:
        entity = record.get("entity_id")
        return (entity, record.get("office_clock"), record.get("signals")) if entity else None

    def _touch(self, clock: str | None = None) -> None:
        self._last_msg_ts = time.time()
        if clock:
            self._clock = max(self._clock, clock)

    def update_profile(self, record: dict) -> None:
        entity = record.get("entity_id")
        if not entity:
            return
        with self._lock:
            self._profiles[entity] = {field: record.get(field) for field in PROFILE_FIELDS}
            self._touch()

    def update_intel(self, record: dict) -> None:
        indicator = record.get("indicator")
        if not indicator:
            return
        with self._lock:
            self._intel[indicator] = {field: record.get(field) for field in INTEL_FIELDS}
            self._touch()

    def intel_map(self) -> dict[str, dict]:
        with self._lock:
            return dict(self._intel)

    def count_event(self, source: str, record: dict) -> None:
        """A raw log arrived (Kafka and mock feeds): only the count and the clock are kept."""
        if source not in SOURCES:
            return
        with self._lock:
            self._logs += 1
            self._touch(record.get("office_clock"))

    def add_features(self, record: dict) -> None:
        """One entity_features row (Kafka and mock feeds): kept slim, for the activity chart."""
        entity, when = record.get("entity_id"), record.get("office_clock")
        if not entity or not when:
            return
        with self._lock:
            windows = self._activity.setdefault(entity, {})
            windows[when] = {field: record.get(field) for field in ACTIVITY_FIELDS}
            while len(windows) > MAX_ACTIVITY_WINDOWS:
                del windows[next(iter(windows))]

    def activity(self, entity_id: str) -> list[dict]:
        with self._lock:
            return sorted(self._activity.get(entity_id, {}).values(), key=lambda row: str(row["office_clock"]))

    def knows(self, entity_id: str) -> bool:
        with self._lock:
            return entity_id in self._profiles

    def add_signal(self, record: dict) -> None:
        key = self._key(record)
        if key is None:
            return
        with self._lock:
            self._signals[key] = record
            # A signal carries the profile, so the page fills in even if the profile table cannot be read.
            if key[0] not in self._profiles and record.get("display_name"):
                self._profiles[key[0]] = {field: record.get(field) for field in PROFILE_FIELDS}
            self._touch(record.get("office_clock"))

    def add_action(self, record: dict) -> None:
        key = self._key(record)
        if key is None:
            return
        with self._lock:
            self._actions[key] = record
            self._touch(record.get("office_clock"))

    def replace(self, *, profiles=None, intel=None, signals=None, actions=None, logs=None, clock=None) -> None:
        """The Lightning poller read whole tables: what it read is the truth, including emptiness."""
        with self._lock:
            if profiles is not None:
                self._profiles = {r["entity_id"]: {f: r.get(f) for f in PROFILE_FIELDS} for r in profiles if r.get("entity_id")}
            if intel is not None:
                self._intel = {r["indicator"]: {f: r.get(f) for f in INTEL_FIELDS} for r in intel if r.get("indicator")}
            if signals is not None:
                self._signals = {self._key(r): r for r in signals if self._key(r)}
            if actions is not None:
                self._actions = {self._key(r): r for r in actions if self._key(r)}
            if logs is not None:
                self._logs = logs
            if clock is not None:
                self._clock = clock
            self._last_msg_ts = time.time()

    # --- reader -------------------------------------------------------------

    def _name(self, entity: str) -> str:
        return (self._profiles.get(entity) or {}).get("display_name") or entity

    def _steps(self, actions: list[dict]) -> list[dict]:
        """An entity's decisions in time order; consecutive repeats of the same thing become one step."""
        steps: list[dict] = []
        for action in actions:
            key = self._key(action)
            evidence = describe(action.get("signals"), self._signals.get(key))
            last = steps[-1] if steps else None
            if last and last["signals"] == action.get("signals") and last["decision"] == action.get("decision"):
                last.update(to=action.get("office_clock"), count=last["count"] + 1, evidence=evidence,
                            reason=action.get("reason"), context_used=action.get("context_used"))
                continue
            steps.append(
                {
                    "from": action.get("office_clock"),
                    "to": action.get("office_clock"),
                    "count": 1,
                    "signals": action.get("signals"),
                    "evidence": evidence,
                    "decision": action.get("decision"),
                    "attack_stage": action.get("attack_stage"),
                    "reason": action.get("reason"),
                    "context_used": action.get("context_used"),
                }
            )
        return steps

    def snapshot(self) -> dict:
        """A JSON-serializable view (serialize with default=str: Avro timestamps are datetimes)."""
        now = time.time()
        with self._lock:
            ordered = sorted(self._actions.values(), key=lambda a: (str(a.get("office_clock")), str(a.get("entity_id"))))
            by_entity: dict[str, list[dict]] = {}
            ignored: dict[str, dict] = {}
            tally = dict.fromkeys(DECISIONS, 0)
            for action in ordered:
                decision = action.get("decision")
                if decision in tally:
                    tally[decision] += 1
                if decision == "IGNORE":
                    # One line per entity: the latest ignored signal, and how many there were.
                    seen = ignored.pop(action["entity_id"], None)
                    ignored[action["entity_id"]] = {
                        "entity_id": action["entity_id"],
                        "display_name": self._name(action["entity_id"]),
                        "first_clock": seen["first_clock"] if seen else action.get("office_clock"),
                        "office_clock": action.get("office_clock"),
                        "count": (seen["count"] if seen else 0) + 1,
                        "evidence": describe(action.get("signals"), self._signals.get(self._key(action))),
                        "reason": action.get("reason"),
                    }
                elif decision in DECISIONS:
                    by_entity.setdefault(action["entity_id"], []).append(action)

            incidents = []
            for entity, actions in by_entity.items():
                worst = max((a["decision"] for a in actions), key=DECISIONS.index)
                first_worst = next(a for a in actions if a["decision"] == worst)
                latest = actions[-1]
                steps = self._steps(actions)
                started, reached = _minutes(actions[0].get("office_clock")), _minutes(first_worst.get("office_clock"))
                destination = next((a.get("top_external_dst") for a in reversed(actions) if a.get("top_external_dst")), None)
                incidents.append(
                    {
                        "entity_id": entity,
                        "profile": self._profiles.get(entity),
                        "worst_decision": worst,
                        "first_clock": actions[0].get("office_clock"),
                        "worst_clock": first_worst.get("office_clock"),
                        "worst_step": next(i for i, s in enumerate(steps) if s["decision"] == worst) + 1,
                        "minutes_to_worst": reached - started if started is not None and reached is not None else None,
                        "steps": steps,
                        "reason": latest.get("reason"),
                        "recommended_action": first_worst.get("recommended_action") if latest["decision"] != worst else latest.get("recommended_action"),
                        "context_used": latest.get("context_used"),
                        "destination": destination,
                        "destination_intel": self._intel.get(destination) if destination else None,
                    }
                )
            incidents.sort(key=lambda i: (-DECISIONS.index(i["worst_decision"]), str(i["first_clock"])))

            pending = [
                {
                    "entity_id": signal["entity_id"],
                    "display_name": self._name(signal["entity_id"]),
                    "office_clock": signal.get("office_clock"),
                    "evidence": describe(signal.get("signals"), signal),
                }
                for key, signal in sorted(self._signals.items(), key=lambda item: str(item[0][1]))
                if key not in self._actions
            ]
            worst = {incident["entity_id"]: STATUS[incident["worst_decision"]] for incident in incidents}
            waiting = {item["entity_id"] for item in pending}
            entities = [
                {
                    "entity_id": entity,
                    "display_name": profile.get("display_name") or entity,
                    "entity_type": profile.get("entity_type"),
                    "department": profile.get("department") or "Other",
                    "criticality": profile.get("criticality"),
                    "expected_behaviour": profile.get("expected_behaviour"),
                    # The most serious thing known about it; a signal still with the agent shows only on a calm entity.
                    "status": worst.get(entity) or ("flagged" if entity in waiting else "explained" if entity in ignored else "quiet"),
                }
                for entity, profile in sorted(
                    self._profiles.items(),
                    key=lambda item: (str(item[1].get("department")), item[1].get("entity_type") == "host", str(item[1].get("display_name"))),
                )
            ]
            return {
                "office_clock": self._clock,
                "funnel": {
                    "logs": self._logs,
                    "signals": len(self._signals),
                    "need_human": tally["ESCALATE_SOC"] + tally["RECOMMEND_CONTAIN"],
                    "entities": len(self._profiles),
                },
                "entities": entities,
                "tally": tally,
                "incidents": incidents,
                "ignored": list(reversed(ignored.values()))[:MAX_IGNORED],
                "pending": pending,
                "intel": sorted(self._intel.values(), key=lambda row: str(row["indicator"])),
                "missing_tables": list(self._missing),
                "live": (now - self._last_msg_ts) < 10 if self._last_msg_ts else False,
                "connection_error": self._connection_error,
                "ts": now,
            }
