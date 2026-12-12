"""The detection rules of pipeline/02, 03 and 04, in plain Python.

The real detection runs in Flink. This module restates it so the offline dashboard feed
(`uv run dashboard --mock`) and the tests can play a morning without a cluster. The thresholds
here are the ones in the SQL; tests/test_pipeline.py fails if the two drift apart.
"""

from __future__ import annotations

from cyberhouse.entities import Entity
from cyberhouse.simulator import CISCO, IDENTITY, MB, PALOALTO

FAILED_LOGINS_MIN = 3
MFA_DENIED_MIN = 3
BULK_DOWNLOAD_MB = 1000
PORT_SCAN_PORTS = 15
FANOUT_HOSTS = 15
HIGH_OUTBOUND_MB = 2000
SPIKE_FLOOR_MB = 500
LARGE_TRANSFER_BYTES = 100 * MB
TRAINING_WINDOWS = 12  # like the real detector, say nothing for an entity's first windows
RECHECK_EVERY_WINDOWS = 3  # standing network conditions: every 15 seconds = every third 5-second window

# Signals that fire in any window. The rest are standing conditions, re-checked every third window.
IMMEDIATE = frozenset(
    {"FAILED_LOGINS", "MFA_FATIGUE", "NEW_COUNTRY", "NEW_DEVICE", "API_KEY_CREATED", "ROLE_GRANTED",
     "AUDIT_LOGGING_DISABLED", "BULK_DOWNLOAD", "OUTBOUND_SPIKE", "THREAT_HIT"}
)


def normalise(topic: str, event: dict) -> dict:
    """One raw vendor event in the common schema of `security_events` (pipeline/02)."""
    if topic == PALOALTO:
        if event["log_type"] == "THREAT":
            event_class = "THREAT"
        else:
            event_class = "CONN_ALLOW" if event["action"] == "allow" else "CONN_DENY"
        return _event(event, "paloalto", event["src"], event_class, event["dst"], event["dport"], event["bytes_sent"])
    if topic == CISCO:
        event_class = "CONN_ALLOW" if event["acl_action"] == "permit" else "CONN_DENY"
        return _event(event, "cisco", event["src_ip"], event_class, event["dst_ip"], event["dst_port"], event["bytes"])
    if topic == IDENTITY:
        return {
            **_event(event, "identity", event["user_id"], event["event_type"], None, None, event["bytes"]),
            "country": event["country"],
            "device_id": event["device_id"],
        }
    raise ValueError(f"unknown topic {topic}")


def _event(raw: dict, source: str, entity_id: str, event_class: str, dst_ip, dst_port, size: int) -> dict:
    return {
        "office_clock": raw["office_clock"],
        "log_source": source,
        "entity_id": entity_id,
        "event_class": event_class,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "is_internal_dst": bool(dst_ip) and dst_ip.startswith("10."),
        "bytes": size,
        "country": None,
        "device_id": None,
    }


def window_counts(entity_id: str, window_start: str, events: list[dict]) -> dict:
    """The per-window columns of `entity_features` (the `windowed` CTE of pipeline/03)."""

    def count(event_class: str) -> int:
        return sum(1 for e in events if e["event_class"] == event_class)

    connections = [e for e in events if e["event_class"] in ("CONN_ALLOW", "CONN_DENY")]
    external = [e for e in events if e["event_class"] == "CONN_ALLOW" and not e["is_internal_dst"]]
    logins = [e for e in events if e["event_class"] == "LOGIN_SUCCESS"]
    large = [e["dst_ip"] for e in external if e["bytes"] >= LARGE_TRANSFER_BYTES]
    return {
        "entity_id": entity_id,
        "office_clock": max(e["office_clock"] for e in events),
        "window_start": window_start,
        "events": len(events),
        "login_failures": count("LOGIN_FAILURE"),
        "login_successes": len(logins),
        "login_country": max((e["country"] for e in logins), default=None),
        "login_device": max((e["device_id"] for e in logins), default=None),
        "mfa_denied": count("MFA_DENIED"),
        "mfa_approved": count("MFA_APPROVED"),
        "api_keys_created": count("API_KEY_CREATED"),
        "roles_granted": count("ROLE_GRANTED"),
        "audit_disabled": count("AUDIT_LOGGING_DISABLED"),
        "download_mb": round(sum(e["bytes"] for e in events if e["event_class"] == "DATA_DOWNLOAD") / MB, 1),
        "distinct_dst_ports": len({e["dst_port"] for e in connections}),
        "distinct_internal_dsts": len({e["dst_ip"] for e in connections if e["is_internal_dst"]}),
        "denied_connections": count("CONN_DENY"),
        "mb_out_external": round(sum(e["bytes"] for e in external) / MB, 1),
        "top_external_dst": max(large, default=None),
        "threat_hits": count("THREAT"),
    }


class History:
    """One entity's history across windows: the OVER (...) part of pipeline/03.

    The spike rule stands in for ML_DETECT_ANOMALIES: after the training windows, anything well
    above the highest volume seen so far is a spike.
    """

    def __init__(self) -> None:
        self.windows = 0
        self.max_mb_out = 0.0
        self.totals = dict.fromkeys(
            ("login_failures_so_far", "mfa_denied_so_far", "iam_changes_so_far", "denied_connections_so_far", "threat_hits_so_far"), 0
        )

    def score(self, counts: dict) -> dict:
        trained = self.windows >= TRAINING_WINDOWS
        expected_max = round(self.max_mb_out * 1.5 + 50, 1) if trained else None
        mb_out = counts["mb_out_external"]
        is_spike = trained and mb_out > expected_max and mb_out >= SPIKE_FLOOR_MB
        self.windows += 1
        self.max_mb_out = max(self.max_mb_out, mb_out)
        self.totals["login_failures_so_far"] += counts["login_failures"]
        self.totals["mfa_denied_so_far"] += counts["mfa_denied"]
        self.totals["iam_changes_so_far"] += counts["api_keys_created"] + counts["roles_granted"] + counts["audit_disabled"]
        self.totals["denied_connections_so_far"] += counts["denied_connections"]
        self.totals["threat_hits_so_far"] += counts["threat_hits"]
        return {**counts, "expected_max_mb_out": expected_max, "is_outbound_spike": bool(is_spike), **self.totals}


def signal_names(features: dict, entity: Entity) -> list[str]:
    """The names pipeline/04 puts in `signals` for one window, in the same order."""
    country, device = features["login_country"], features["login_device"]
    checks = (
        ("FAILED_LOGINS", features["login_failures"] >= FAILED_LOGINS_MIN),
        ("MFA_FATIGUE", features["mfa_denied"] >= MFA_DENIED_MIN),
        ("NEW_COUNTRY", country is not None and country not in entity.usual_countries),
        ("NEW_DEVICE", device is not None and device not in entity.known_devices),
        ("API_KEY_CREATED", features["api_keys_created"] > 0),
        ("ROLE_GRANTED", features["roles_granted"] > 0),
        ("AUDIT_LOGGING_DISABLED", features["audit_disabled"] > 0),
        ("BULK_DOWNLOAD", features["download_mb"] >= BULK_DOWNLOAD_MB),
        ("PORT_SCAN", features["distinct_dst_ports"] >= PORT_SCAN_PORTS),
        ("LATERAL_FANOUT", features["distinct_internal_dsts"] >= FANOUT_HOSTS),
        ("OUTBOUND_SPIKE", features["is_outbound_spike"]),
        ("HIGH_OUTBOUND", features["mb_out_external"] >= HIGH_OUTBOUND_MB),
        ("THREAT_HIT", features["threat_hits"] > 0),
    )
    return [name for name, on in checks if on]


def is_signal(names: list[str], window_index: int) -> bool:
    """The WHERE of pipeline/04: immediate signals always, standing conditions every third window."""
    if any(name in IMMEDIATE for name in names):
        return True
    return bool(names) and window_index % RECHECK_EVERY_WINDOWS == 0
