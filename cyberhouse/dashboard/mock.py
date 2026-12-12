"""Offline feed for the dashboard (`uv run dashboard --mock`): no Kafka, no keys.

It plays the real simulated morning (`simulator.workday`) and stands in for the pipeline with the
plain-Python rules in `cyberhouse.detection`. The "agent" is a rule that follows the prompt of
`pipeline/08`: the two lookups (its earlier decisions about the entity, and threat intel), then the
two steps. So the decisions match the scenario table in the README, and adding an address to threat
intel while the morning plays changes the next decision about it, as it does with the real agent.

`events_for_morning` is a pure generator, which is what the tests drive.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator

from cyberhouse import detection, intel as threat_intel
from cyberhouse.dashboard.state import BoardState
from cyberhouse.entities import BY_ID, CONTAIN, ENTITIES, ESCALATE, IGNORE, WATCH, Entity, clock, minutes
from cyberhouse.simulator import DEFAULT_END, DEFAULT_START, WINDOW_SEC, workday

SECONDS_PER_MINUTE = 1.0
PAUSE_BETWEEN_MORNINGS_SEC = 6
AGENT_DELAY_MINUTES = 3  # the real agent takes a few seconds per decision

STAGE = {
    "FAILED_LOGINS": "Credential Access",
    "MFA_FATIGUE": "Credential Access",
    "NEW_COUNTRY": "Initial Access",
    "NEW_DEVICE": "Initial Access",
    "API_KEY_CREATED": "Persistence",
    "ROLE_GRANTED": "Persistence",
    "AUDIT_LOGGING_DISABLED": "Defense Evasion",
    "PORT_SCAN": "Discovery",
    "LATERAL_FANOUT": "Lateral Movement",
    "THREAT_HIT": "Command and Control",
    "BULK_DOWNLOAD": "Exfiltration",
    "HIGH_OUTBOUND": "Exfiltration",
    "OUTBOUND_SPIKE": "Exfiltration",
}
# Least to most serious: the stage of the most serious signal left is the one reported.
STAGE_ORDER = ("Credential Access", "Initial Access", "Persistence", "Defense Evasion", "Discovery",
               "Lateral Movement", "Command and Control", "Exfiltration")
IAM_CHANGES = {"API_KEY_CREATED", "ROLE_GRANTED", "AUDIT_LOGGING_DISABLED"}
WORDS = {
    "FAILED_LOGINS": "failed logins", "MFA_FATIGUE": "a burst of denied MFA prompts", "NEW_COUNTRY": "a login from a new country",
    "NEW_DEVICE": "a login on an unknown device", "API_KEY_CREATED": "a new API key", "ROLE_GRANTED": "a new admin role",
    "AUDIT_LOGGING_DISABLED": "audit logging switched off", "BULK_DOWNLOAD": "a bulk download", "PORT_SCAN": "a port scan",
    "LATERAL_FANOUT": "connections to many internal hosts", "OUTBOUND_SPIKE": "a sudden jump in outbound data",
    "HIGH_OUTBOUND": "a high volume of outbound data", "THREAT_HIT": "a firewall threat signature",
}
OUTBOUND = {"HIGH_OUTBOUND", "OUTBOUND_SPIKE"}
PROFILE_COLUMNS = ("entity_type", "display_name", "department", "criticality", "privileged", "usual_countries",
                   "known_devices", "expected_behaviour")


def profile_record(entity: Entity) -> dict:
    return {"entity_id": entity.entity_id, **{column: getattr(entity, column) for column in PROFILE_COLUMNS}}


def explained(entity: Entity, name: str, signal: dict) -> bool:
    """Step 1 of the agent prompt: does the profile account for this signal?"""
    usual_login = signal["login_country"] in entity.usual_countries.split(",") and signal["login_device"] in entity.known_devices.split(",")
    if name == "FAILED_LOGINS":
        return signal["login_failures_so_far"] < 5 and signal["login_successes"] >= 1 and usual_login
    rule = entity.explains
    if rule is None or name not in rule.signals:
        return False
    if not minutes(rule.start) <= minutes(signal["office_clock"]) <= minutes(rule.end):
        return False
    if name == "NEW_COUNTRY":
        return signal["login_country"] in rule.countries and signal["login_device"] in entity.known_devices.split(",")
    if name in OUTBOUND:
        return signal["top_external_dst"] in rule.destinations
    return True


def seed_intel() -> dict[str, dict]:
    return {row["indicator"]: dict(row) for row in threat_intel.SEED}


def decide(entity: Entity, signal: dict, intel: dict[str, dict] | None = None, earlier: tuple[str, ...] = ()) -> dict:
    """Stand in for the cyber_sentinel agent: the same lookups and the same two steps as its prompt.

    `intel` is what the threat_intel lookup would return (by address); `earlier` is what the
    security_actions lookup would return: the decisions already made about this entity today.
    """
    names = signal["signals"].split(", ")
    left = [name for name in names if not explained(entity, name, signal)]
    credential_history = signal["login_failures_so_far"] >= 5 or signal["mfa_denied_so_far"] >= 3
    host_history = signal["denied_connections_so_far"] >= 50 or signal["threat_hits_so_far"] >= 1
    destination = signal["top_external_dst"]
    listed = (intel or {}).get(destination) if destination else None
    serious_before = [d for d in earlier if d in (ESCALATE, CONTAIN)]
    context = (f"{len(earlier)} earlier decisions for this entity today, {len(serious_before)} of them escalations"
               if earlier else "No earlier decisions for this entity")
    if destination:
        context += f"; {destination} is listed in threat intel as a {listed['category']}" if listed else f"; {destination} is not in threat intel"
    context += "."
    action = None
    if not left:
        decision, stage = IGNORE, "None"
        reason = f"Explained by the profile: {entity.expected_behaviour}."
        if names == ["FAILED_LOGINS"]:
            reason = (f"{signal['login_failures']} failed logins followed in the same window by a login from "
                      f"{signal['login_country']} on the known device {signal['login_device']}: a mistyped password.")
    else:
        stage = max((STAGE[name] for name in left), key=STAGE_ORDER.index)
        evidence = ", ".join(WORDS[name] for name in left)
        evidence = evidence[0].upper() + evidence[1:]
        if not entity.is_host and credential_history and (IAM_CHANGES | {"BULK_DOWNLOAD"}) & set(left):
            decision = CONTAIN
            reason = (f"{evidence} after {signal['login_failures_so_far']} failed logins and {signal['mfa_denied_so_far']} "
                      "denied MFA prompts today; the profile expects none of it.")
            action = "Disable the account, revoke its sessions and API keys, and review what was touched."
        elif entity.is_host and (host_history or listed) and OUTBOUND & set(left):
            decision = CONTAIN
            if listed:
                reason = (f"{signal['mb_out_external']:.0f} MB sent to {destination}, which threat intel lists as a "
                          f"{listed['category']}; the profile names no such destination.")
            else:
                reason = (f"{signal['mb_out_external']:.0f} MB sent to {destination} after "
                          f"{signal['denied_connections_so_far']} denied connections and {signal['threat_hits_so_far']} threat hits today; "
                          "the profile names no such destination.")
            action = "Isolate the host from the network, block the destination, and start incident response."
        elif (
            "MFA_FATIGUE" in left
            or ({"NEW_COUNTRY", "NEW_DEVICE"} & set(left) and credential_history)
            or IAM_CHANGES & set(left)
            or {"PORT_SCAN", "LATERAL_FANOUT", "THREAT_HIT"} & set(left)
            or serious_before
        ):
            decision = ESCALATE
            reason = f"{evidence}: not explained by the profile ({entity.expected_behaviour}). No damage is shown yet."
            action = "Have an analyst review this entity now and confirm with its owner whether the activity is theirs."
        else:
            decision = WATCH
            reason = f"{evidence}, with no follow-on yet. Nothing in the profile explains it."
            action = "Keep the entity under watch and alert on the next unusual login, IAM change or transfer."
    return {
        "entity_id": entity.entity_id,
        "display_name": entity.display_name,
        "entity_type": entity.entity_type,
        "criticality": entity.criticality,
        "office_clock": signal["office_clock"],
        "signals": signal["signals"],
        "top_external_dst": destination,
        "decision": decision,
        "attack_stage": stage,
        "reason": reason,
        "recommended_action": action,
        "context_used": context,
        "agent_status": "SUCCESS",
        "raw_response": (f"Decision: {decision}\nAttack Stage: {stage}\nReason: {reason}\n"
                         f"Recommended Action: {action or 'N/A'}\nContext Used: {context}"),
    }


def events_for_morning(
    seed: int = 42, start: str = DEFAULT_START, end: str = DEFAULT_END, intel: Callable[[], dict[str, dict]] | None = None
) -> Iterator[tuple[int, str, dict]]:
    """Yield (minute, kind, record) for one morning, in order.

    kind is one of: profile, intel, raw (record is {"topic", ...raw event}), features, signal, action.
    `intel` returns the threat-intel rows at the moment a decision is made, so a row added while
    the morning plays is seen by the next decision. Left out, the seed rows are used throughout.
    """
    first = minutes(start)
    for entity in ENTITIES:
        yield first, "profile", profile_record(entity)
    for row in threat_intel.SEED:
        yield first, "intel", dict(row)
    intel = intel or seed_intel

    window: dict[str, list[dict]] = {}
    history = {entity.entity_id: detection.History() for entity in ENTITIES}
    earlier: dict[str, list[str]] = {}
    pending: list[tuple[int, dict]] = []  # (minute due, signal)

    def answer(signal: dict) -> dict:
        entity = BY_ID[signal["entity_id"]]
        action = decide(entity, signal, intel(), tuple(earlier.get(entity.entity_id, ())))
        earlier.setdefault(entity.entity_id, []).append(action["decision"])
        return action

    for minute, events in workday(start, end, seed):
        for _, signal in [p for p in pending if p[0] <= minute]:
            yield minute, "action", answer(signal)
        pending = [p for p in pending if p[0] > minute]

        for topic, event in events:
            yield minute, "raw", {"topic": topic, **event}
            normal = detection.normalise(topic, event)
            window.setdefault(normal["entity_id"], []).append(normal)

        if (minute - first + 1) % WINDOW_SEC:
            continue
        window_index = (minute - first) // WINDOW_SEC
        closing, window = window, {}
        for entity in ENTITIES:  # profile order, so the feed is deterministic
            rows = closing.get(entity.entity_id)
            if not rows:
                continue
            counts = detection.window_counts(entity.entity_id, clock(minute - WINDOW_SEC + 1), rows)
            features = history[entity.entity_id].score(counts)
            yield minute, "features", features
            names = detection.signal_names(features, entity)
            if not detection.is_signal(names, window_index):
                continue
            signal = {
                **{k: v for k, v in features.items() if k not in ("events", "api_keys_created", "roles_granted", "audit_disabled", "is_outbound_spike")},
                "signals": ", ".join(names),
                **{k: v for k, v in profile_record(entity).items() if k != "entity_id"},
            }
            yield minute, "signal", signal
            pending.append((minute + AGENT_DELAY_MINUTES, signal))

    for _, signal in pending:
        yield minutes(end), "action", answer(signal)


def routes_into(state: BoardState) -> dict[str, Callable[[dict], None]]:
    return {
        "profile": state.update_profile,
        "intel": state.update_intel,
        "raw": lambda record: state.count_event(record["topic"], record),
        "features": lambda record: None,
        "signal": state.add_signal,
        "action": state.add_action,
    }


def run_mock(state: BoardState, stop, seconds_per_minute: float = SECONDS_PER_MINUTE) -> None:
    """Play mornings into `state` until `stop` is set. A new morning starts with a clean page.

    Threat intel is read from `state` at each decision, so the page's "Add to threat intel" button
    (which writes to `state` in mock mode) changes the next decision.
    """
    while not stop.is_set():
        state.reset()
        routes = routes_into(state)
        began = time.time()
        first = None
        for minute, kind, record in events_for_morning(intel=state.intel_map):
            if stop.is_set():
                return
            first = minute if first is None else first
            wait = began + (minute - first) * seconds_per_minute - time.time()
            if wait > 0 and stop.wait(wait):
                return
            routes[kind](record)
        stop.wait(PAUSE_BETWEEN_MORNINGS_SEC)
