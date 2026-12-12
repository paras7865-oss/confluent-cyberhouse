"""The dashboard's state object and its offline feed (no network, no Kafka)."""

import json
from collections import Counter
from datetime import datetime

from helpers import pipeline_sql, selected, source_columns

from cyberhouse.dashboard import mock
from cyberhouse.dashboard.state import DECISIONS, MAX_ACTIONS, MAX_SIGNALS, PROFILE_FIELDS, SOURCES, BoardState
from cyberhouse.entities import BY_ID, ENTITIES

EVENTS = list(mock.events_for_morning())


def of_kind(kind: str) -> list[dict]:
    return [record for _, k, record in EVENTS if k == kind]


def actions_for(entity_id: str) -> list[dict]:
    return [a for a in of_kind("action") if a["entity_id"] == entity_id]


def in_first_seen_order(values) -> tuple:
    return tuple(dict.fromkeys(values))


# ---- the mock produces records shaped like the real topics ------------------


def test_mock_records_have_exactly_the_real_columns():
    assert list(of_kind("profile")[0]) == source_columns("04-source-entity-profile.sql")
    assert sorted(of_kind("features")[0]) == sorted(selected(pipeline_sql("03")))
    assert sorted(of_kind("signal")[0]) == sorted(selected(pipeline_sql("04")))
    assert sorted(of_kind("action")[0]) == sorted(selected(pipeline_sql("07")))


def test_state_reads_only_columns_the_topics_have():
    assert set(PROFILE_FIELDS) < set(source_columns("04-source-entity-profile.sql"))
    assert {"entity_id", "office_clock", "signals", "display_name"} <= set(selected(pipeline_sql("04")))
    assert {"entity_id", "office_clock", "signals", "decision", "attack_stage"} <= set(selected(pipeline_sql("07")))


# ---- the morning ends with the decisions the README promises ---------------


def test_every_entity_gets_exactly_the_decisions_its_scenario_expects():
    for entity in ENTITIES:
        decisions = in_first_seen_order(a["decision"] for a in actions_for(entity.entity_id))
        assert decisions == entity.expected_decisions, entity.entity_id


def test_every_signal_is_answered_once():
    signals = Counter((s["entity_id"], s["office_clock"], s["signals"]) for s in of_kind("signal"))
    actions = Counter((a["entity_id"], a["office_clock"], a["signals"]) for a in of_kind("action"))
    assert signals == actions and set(signals.values()) == {1}


def test_the_takeover_walks_the_kill_chain_in_order():
    stages = in_first_seen_order(a["attack_stage"] for a in actions_for("meera.iyer"))
    assert stages == ("Credential Access", "Initial Access", "Persistence", "Exfiltration")
    stages = in_first_seen_order(a["attack_stage"] for a in actions_for("10.0.5.23"))
    assert stages == ("Lateral Movement", "Exfiltration")


def test_the_same_signal_means_different_things_for_different_entities():
    def decisions(name: str) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for action in of_kind("action"):
            if name in action["signals"].split(", "):
                out.setdefault(action["entity_id"], set()).add(action["decision"])
        return out

    assert decisions("HIGH_OUTBOUND") == {"10.0.9.10": {"IGNORE"}, "10.0.5.23": {"RECOMMEND_CONTAIN"}}
    assert decisions("LATERAL_FANOUT") == {"10.0.2.5": {"IGNORE"}, "10.0.5.23": {"ESCALATE_SOC"}}
    assert decisions("NEW_COUNTRY") == {"asha.rao": {"IGNORE"}, "meera.iyer": {"ESCALATE_SOC"}}
    assert decisions("FAILED_LOGINS") == {"vikram.nair": {"IGNORE"}, "meera.iyer": {"WATCH"}}


def test_only_ignored_signals_have_no_next_step_and_no_stage():
    for action in of_kind("action"):
        assert (action["recommended_action"] is None) == (action["decision"] == "IGNORE")
        assert (action["attack_stage"] == "None") == (action["decision"] == "IGNORE")
        assert action["decision"] in DECISIONS


def test_no_spike_before_the_detector_has_trained():
    features = of_kind("features")
    assert not any(f["is_outbound_spike"] for f in features if f["office_clock"] < "09:00")
    assert all(f["expected_max_mb_out"] is None for f in features if f["office_clock"] < "08:55")
    assert {f["entity_id"] for f in features if f["is_outbound_spike"]} == {"10.0.9.10", "10.0.5.23"}


def test_an_explanation_only_holds_inside_its_hours_and_for_its_destination():
    backup = BY_ID["10.0.9.10"]
    signal = next(s for s in of_kind("signal") if s["entity_id"] == "10.0.9.10")
    assert mock.decide(backup, signal)["decision"] == "IGNORE"
    assert mock.decide(backup, {**signal, "office_clock": "14:00"})["decision"] == "WATCH"
    assert mock.decide(backup, {**signal, "top_external_dst": "198.51.100.77"})["decision"] == "WATCH"
    assert mock.decide(backup, {**signal, "top_external_dst": "198.51.100.77", "threat_hits_so_far": 1})["decision"] == "RECOMMEND_CONTAIN"


# ---- BoardState ---------------------------------------------------------------


def play(state: BoardState, until: str = "99:99") -> None:
    routes = {
        "profile": state.update_profile,
        "raw": lambda record: state.count_event(record["topic"], record),
        "features": lambda record: None,
        "signal": state.add_signal,
        "action": state.add_action,
    }
    for minute, kind, record in EVENTS:
        if f"{minute // 60:02d}:{minute % 60:02d}" > until:
            break
        routes[kind](record)


def test_empty_state_is_locked_and_not_live():
    snap = BoardState().snapshot()
    assert snap["entities"] == [] and snap["live"] is False
    assert snap["reveal"] == {"signals": False, "actions": False}
    assert snap["connection_error"] is None


def test_logs_alone_fill_the_feeds_but_leave_both_panels_locked():
    state = BoardState()
    play(state, until="08:30")
    snap = state.snapshot()
    assert snap["live"] and snap["office_clock"] == "08:30"
    assert set(snap["sources"]) == set(SOURCES) and all(snap["sources"][s]["total"] > 0 for s in SOURCES)
    assert len(snap["entities"]) == 9 and all(not e["marks"] for e in snap["entities"])
    assert snap["reveal"] == {"signals": False, "actions": False}


def test_a_signal_waits_on_the_board_until_the_agent_answers():
    state = BoardState()
    signal = next(s for s in of_kind("signal") if s["entity_id"] == "meera.iyer")
    state.add_signal(signal)
    (mark,) = state.snapshot()["entities"][0]["marks"]
    assert mark["decision"] is None and mark["office_clock"] == signal["office_clock"]
    state.add_action(mock.decide(BY_ID["meera.iyer"], signal))
    (mark,) = state.snapshot()["entities"][0]["marks"]
    assert (mark["decision"], mark["attack_stage"]) == ("WATCH", "Credential Access")


def test_a_full_morning_snapshot():
    state = BoardState()
    play(state)
    snap = state.snapshot()
    worst = {e["entity_id"]: e["worst_decision"] for e in snap["entities"]}
    assert worst == {entity.entity_id: (entity.expected_decisions[-1] if entity.expected_decisions else None) for entity in ENTITIES}
    assert [e["entity_id"] for e in snap["entities"]][:5] == sorted(e.entity_id for e in ENTITIES if not e.is_host)
    assert sum(snap["tally"].values()) == len(of_kind("action")) == sum(len(e["marks"]) for e in snap["entities"])
    assert snap["tally"]["RECOMMEND_CONTAIN"] == 5 and snap["tally"]["IGNORE"] == 6
    assert len(snap["signals"]) <= MAX_SIGNALS and len(snap["actions"]) <= MAX_ACTIONS
    assert snap["actions"][0]["office_clock"] >= snap["actions"][-1]["office_clock"]
    assert snap["reveal"] == {"signals": True, "actions": True}


def test_a_signal_fills_in_a_profile_the_profile_topic_never_delivered():
    state = BoardState()
    state.add_signal(of_kind("signal")[0])
    entity = state.snapshot()["entities"][0]
    assert entity["profile"]["display_name"] and set(entity["profile"]) == set(PROFILE_FIELDS)


def test_reset_clears_the_board_for_the_next_morning():
    state = BoardState()
    play(state)
    state.reset()
    snap = state.snapshot()
    assert snap["entities"] == [] and sum(snap["tally"].values()) == 0 and snap["office_clock"] == ""


def test_errors_are_published_and_cleared():
    state = BoardState()
    state.record_error("SASL_AUTHENTICATION_FAILED", "Kafka rejected the API key.")
    assert state.snapshot()["connection_error"]["code"] == "SASL_AUTHENTICATION_FAILED"
    state.clear_error()
    assert state.snapshot()["connection_error"] is None


def test_records_without_an_entity_are_dropped_and_odd_decisions_are_not_tallied():
    state = BoardState()
    state.update_profile({"display_name": "nobody"})
    state.count_event("some_other_topic", {"office_clock": "09:00"})
    state.add_action({"entity_id": "x", "office_clock": "09:00", "signals": "THREAT_HIT", "decision": "PANIC"})
    snap = state.snapshot()
    assert sum(snap["tally"].values()) == 0 and snap["office_clock"] == ""
    assert [e["entity_id"] for e in snap["entities"]] == ["x"] and snap["entities"][0]["worst_decision"] is None


def test_snapshot_serializes_with_avro_timestamps():
    state = BoardState()
    state.add_signal({**of_kind("signal")[0], "window_start": datetime(2026, 12, 12, 9, 0)})
    json.dumps(state.snapshot(), default=str)
