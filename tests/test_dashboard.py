"""The dashboard's state object, its offline feed, the Lightning poller and the one write (no network)."""

import json
from collections import Counter
from datetime import datetime

from fastapi.testclient import TestClient
from helpers import pipeline_sql, selected, source_columns

from cyberhouse.dashboard import lightning_feed, mock
from cyberhouse.dashboard.server import create_app
from cyberhouse.dashboard.state import DECISIONS, INTEL_FIELDS, PROFILE_FIELDS, BoardState, describe
from cyberhouse.entities import BY_ID, ENTITIES, EXFIL_DESTINATION, LEAK_DESTINATION
from cyberhouse.lightning import LightningError, cluster_id, convert, rows_from

EVENTS = list(mock.events_for_morning())


def of_kind(kind: str, events=EVENTS) -> list[dict]:
    return [record for _, k, record in events if k == kind]


def actions_for(entity_id: str, events=EVENTS) -> list[dict]:
    return [a for a in of_kind("action", events) if a["entity_id"] == entity_id]


def in_first_seen_order(values) -> tuple:
    return tuple(dict.fromkeys(values))


def play(state: BoardState, until: str = "99:99", events=EVENTS) -> None:
    routes = mock.routes_into(state)
    for minute, kind, record in events:
        if f"{minute // 60:02d}:{minute % 60:02d}" > until:
            break
        routes[kind](record)


def full_morning() -> dict:
    state = BoardState()
    play(state)
    return state.snapshot()


# ---- the mock produces records shaped like the real topics ------------------


def test_mock_records_have_exactly_the_real_columns():
    assert list(of_kind("profile")[0]) == source_columns("04-source-entity-profile.sql")
    assert list(of_kind("intel")[0]) == source_columns("06-source-threat-intel.sql")
    assert sorted(of_kind("features")[0]) == sorted(selected(pipeline_sql("03")))
    assert sorted(of_kind("signal")[0]) == sorted(selected(pipeline_sql("04")))
    assert sorted(of_kind("action")[0]) == sorted(selected(pipeline_sql("09")))


def test_state_and_page_read_only_columns_the_topics_have():
    assert set(PROFILE_FIELDS) < set(source_columns("04-source-entity-profile.sql"))
    assert tuple(source_columns("06-source-threat-intel.sql")) == INTEL_FIELDS
    actions = set(selected(pipeline_sql("09")))
    assert {"entity_id", "office_clock", "signals", "decision", "attack_stage", "reason", "recommended_action",
            "context_used", "top_external_dst"} <= actions
    polled = {topic: sql for _, topic, sql, _ in lightning_feed.POLLS}
    assert set(polled) == {"security_actions", "entity_signals", "entity_features", "entity_profile", "threat_intel"}
    assert {"entity_id", "office_clock", "events"} <= set(selected(pipeline_sql("03")))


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

    assert decisions("HIGH_OUTBOUND") == {"10.0.9.10": {"IGNORE"}, "10.0.5.23": {"RECOMMEND_CONTAIN"}, "10.0.5.31": {"WATCH"}}
    assert decisions("LATERAL_FANOUT") == {"10.0.2.5": {"IGNORE"}, "10.0.5.23": {"ESCALATE_SOC"}}
    assert decisions("NEW_COUNTRY") == {"asha.rao": {"IGNORE"}, "meera.iyer": {"ESCALATE_SOC"}}
    assert decisions("FAILED_LOGINS") == {"vikram.nair": {"IGNORE"}, "meera.iyer": {"WATCH"}}


def test_only_ignored_signals_have_no_next_step_and_no_stage():
    for action in of_kind("action"):
        assert (action["recommended_action"] is None) == (action["decision"] == "IGNORE")
        assert (action["attack_stage"] == "None") == (action["decision"] == "IGNORE")
        assert action["decision"] in DECISIONS and action["context_used"]


def test_no_spike_before_the_detector_has_trained():
    features = of_kind("features")
    assert not any(f["is_outbound_spike"] for f in features if f["office_clock"] < "09:00")
    assert all(f["expected_max_mb_out"] is None for f in features if f["office_clock"] < "08:55")
    assert {f["entity_id"] for f in features if f["is_outbound_spike"]} == {"10.0.9.10", "10.0.5.23", "10.0.5.31"}


def test_an_explanation_only_holds_inside_its_hours_and_for_its_destination():
    backup = BY_ID["10.0.9.10"]
    signal = next(s for s in of_kind("signal") if s["entity_id"] == "10.0.9.10")
    assert mock.decide(backup, signal)["decision"] == "IGNORE"
    assert mock.decide(backup, {**signal, "office_clock": "14:00"})["decision"] == "WATCH"
    assert mock.decide(backup, {**signal, "top_external_dst": "198.51.100.77"})["decision"] == "WATCH"
    assert mock.decide(backup, {**signal, "top_external_dst": "198.51.100.77", "threat_hits_so_far": 1})["decision"] == "RECOMMEND_CONTAIN"


# ---- what the agent's two lookups change --------------------------------------


def test_threat_intel_turns_a_watch_into_containment():
    leak = BY_ID["10.0.5.31"]
    signal = next(s for s in of_kind("signal") if s["entity_id"] == "10.0.5.31")
    before = mock.decide(leak, signal, mock.seed_intel())
    assert before["decision"] == "WATCH" and f"{LEAK_DESTINATION} is not in threat intel" in before["context_used"]
    listed = {**mock.seed_intel(), LEAK_DESTINATION: {"category": "exfiltration drop site"}}
    after = mock.decide(leak, signal, listed)
    assert after["decision"] == "RECOMMEND_CONTAIN"
    assert "exfiltration drop site" in after["reason"] and "exfiltration drop site" in after["context_used"]


def test_threat_intel_does_not_override_what_the_profile_explains():
    backup = BY_ID["10.0.9.10"]
    signal = next(s for s in of_kind("signal") if s["entity_id"] == "10.0.9.10")
    listed = {signal["top_external_dst"]: {"category": "command-and-control server"}}
    assert mock.decide(backup, signal, listed)["decision"] == "IGNORE"


def test_an_address_added_mid_morning_changes_only_the_decisions_after_it():
    intel = mock.seed_intel()
    events = []
    for minute, kind, record in mock.events_for_morning(intel=lambda: intel):
        events.append((minute, kind, record))
        if kind == "action" and record["entity_id"] == "10.0.5.31" and record["office_clock"] == "11:04":
            intel[LEAK_DESTINATION] = {"category": "exfiltration drop site"}  # the analyst clicks the button
    assert [a["decision"] for a in actions_for("10.0.5.31", events)] == ["WATCH", "WATCH", "RECOMMEND_CONTAIN", "RECOMMEND_CONTAIN"]


def test_an_earlier_escalation_makes_the_next_weak_signal_an_escalation():
    leak = BY_ID["10.0.5.31"]
    signal = next(s for s in of_kind("signal") if s["entity_id"] == "10.0.5.31")
    assert mock.decide(leak, signal, earlier=("WATCH",))["decision"] == "WATCH"
    again = mock.decide(leak, signal, earlier=("WATCH", "ESCALATE_SOC"))
    assert again["decision"] == "ESCALATE_SOC" and "2 earlier decisions" in again["context_used"]


def test_the_known_bad_destination_is_named_from_the_seed():
    contain = next(a for a in actions_for("10.0.5.23") if a["decision"] == "RECOMMEND_CONTAIN")
    assert contain["top_external_dst"] == EXFIL_DESTINATION and "command-and-control server" in contain["context_used"]


# ---- BoardState: the page's picture ---------------------------------------------


def test_empty_state_has_no_incidents_and_is_not_live():
    snap = BoardState().snapshot()
    assert snap["incidents"] == [] and snap["ignored"] == [] and snap["pending"] == [] and snap["live"] is False
    assert snap["funnel"] == {"logs": 0, "signals": 0, "need_human": 0, "entities": 0}
    assert snap["connection_error"] is None and snap["missing_tables"] == [] and snap["entities"] == []


def test_logs_alone_fill_the_funnel_and_nothing_else():
    state = BoardState()
    play(state, until="08:30")
    snap = state.snapshot()
    assert snap["live"] and snap["office_clock"] == "08:30"
    assert snap["funnel"]["logs"] > 2000 and snap["funnel"]["signals"] == 0 and snap["funnel"]["entities"] == 80
    assert {e["status"] for e in snap["entities"]} == {"quiet"}
    assert snap["incidents"] == [] and len(snap["intel"]) == 3


def test_a_signal_waits_with_the_agent_until_it_is_answered():
    state = BoardState()
    signal = next(s for s in of_kind("signal") if s["entity_id"] == "meera.iyer")
    state.add_signal(signal)
    snap = state.snapshot()
    assert [p["display_name"] for p in snap["pending"]] == ["Meera Iyer"] and snap["incidents"] == []
    assert snap["pending"][0]["evidence"] == ["10 failed logins"]
    state.add_action(mock.decide(BY_ID["meera.iyer"], signal))
    snap = state.snapshot()
    assert snap["pending"] == [] and [i["worst_decision"] for i in snap["incidents"]] == ["WATCH"]


def test_the_funnel_counts_the_whole_morning():
    snap = full_morning()
    assert snap["funnel"] == {"logs": len(of_kind("raw")), "signals": len(of_kind("signal")), "need_human": 9, "entities": 80}
    assert snap["tally"] == {"IGNORE": 6, "WATCH": 6, "ESCALATE_SOC": 4, "RECOMMEND_CONTAIN": 5}
    assert sum(snap["tally"].values()) == snap["funnel"]["signals"]


def test_every_entity_has_a_status_for_the_grid_and_most_are_quiet():
    snap = full_morning()
    status = {e["entity_id"]: e["status"] for e in snap["entities"]}
    assert Counter(status.values()) == {"quiet": 72, "explained": 4, "contain": 2, "escalate": 1, "watch": 1}
    assert (status["meera.iyer"], status["svc-deploy"], status["10.0.5.31"], status["asha.rao"], status["rohan.das"]) == (
        "contain", "escalate", "watch", "explained", "quiet")
    departments = [e["department"] for e in snap["entities"]]
    assert departments == sorted(departments) and set(snap["entities"][0]) == {
        "entity_id", "display_name", "entity_type", "department", "criticality", "expected_behaviour", "status"}


def test_a_signal_with_the_agent_marks_a_calm_entity_as_flagged():
    state = BoardState()
    play(state, until="08:10")
    state.add_signal(next(s for s in of_kind("signal") if s["entity_id"] == "asha.rao"))
    status = {e["entity_id"]: e["status"] for e in state.snapshot()["entities"]}
    assert status["asha.rao"] == "flagged" and Counter(status.values())["quiet"] == 79


def test_activity_is_one_entitys_windows_in_time_order():
    state = BoardState()
    play(state)
    rows = state.activity("10.0.5.23")
    assert [row["office_clock"] for row in rows] == sorted(row["office_clock"] for row in rows) and len(rows) == 45
    assert set(rows[0]) == {"office_clock", "events", "mb_out_external", "expected_max_mb_out", "download_mb", "login_failures", "denied_connections"}
    assert max(row["mb_out_external"] for row in rows) > 3500 and state.activity("nobody") == []
    assert set(rows[0]) <= set(selected(pipeline_sql("03")))


def test_incidents_are_the_entities_that_need_attention_worst_first():
    snap = full_morning()
    expected = {e.entity_id: e.expected_decisions[-1] for e in ENTITIES if e.expected_decisions and e.expected_decisions != ("IGNORE",)}
    assert {i["entity_id"]: i["worst_decision"] for i in snap["incidents"]} == expected
    assert [i["entity_id"] for i in snap["incidents"]] == ["meera.iyer", "10.0.5.23", "svc-deploy", "10.0.5.31"]


def test_an_incident_is_a_chain_of_steps_in_plain_words():
    meera = full_morning()["incidents"][0]
    assert [(s["from"], s["to"], s["count"], s["decision"]) for s in meera["steps"]] == [
        ("10:04", "10:09", 2, "WATCH"),
        ("10:13", "10:13", 1, "ESCALATE_SOC"),
        ("10:16", "10:16", 1, "ESCALATE_SOC"),
        ("10:22", "10:22", 1, "RECOMMEND_CONTAIN"),
        ("10:39", "10:44", 2, "RECOMMEND_CONTAIN"),
    ]
    assert [s["evidence"] for s in meera["steps"]] == [
        ["10 failed logins"], ["4 MFA prompts denied"], ["login from RO", "unknown device UNKNOWN-7F3A"],
        ["new API key created"], ["1.5 GB downloaded"],
    ]
    assert (meera["first_clock"], meera["worst_clock"], meera["worst_step"], meera["minutes_to_worst"]) == ("10:04", "10:22", 4, 18)
    assert meera["recommended_action"].startswith("Disable the account") and meera["profile"]["display_name"] == "Meera Iyer"
    assert meera["destination"] is None


def test_an_incident_knows_whether_its_destination_is_in_threat_intel():
    by_entity = {i["entity_id"]: i for i in full_morning()["incidents"]}
    assert by_entity["10.0.5.23"]["destination"] == EXFIL_DESTINATION
    assert by_entity["10.0.5.23"]["destination_intel"]["category"] == "command-and-control server"
    assert by_entity["10.0.5.31"]["destination"] == LEAK_DESTINATION and by_entity["10.0.5.31"]["destination_intel"] is None


def test_ignored_signals_are_one_line_per_entity():
    ignored = {i["display_name"]: i for i in full_morning()["ignored"]}
    assert set(ignored) == {"Vikram Nair", "Asha Rao", "backup-srv-01", "sec-scanner-01"}
    assert (ignored["backup-srv-01"]["count"], ignored["backup-srv-01"]["first_clock"], ignored["backup-srv-01"]["office_clock"]) == (2, "09:19", "09:34")
    assert ignored["Asha Rao"]["evidence"] == ["login from SG"] and "Singapore" in ignored["Asha Rao"]["reason"]


def test_describe_falls_back_to_the_signal_names_without_the_numbers():
    assert describe("PORT_SCAN, LATERAL_FANOUT", None) == ["port scan", "lateral fanout"]
    both = {"mb_out_external": 5100.0, "top_external_dst": "203.0.113.50"}
    assert describe("OUTBOUND_SPIKE, HIGH_OUTBOUND", both) == ["sudden jump: 5.1 GB sent to 203.0.113.50"]


def test_delivering_the_same_rows_twice_changes_nothing():
    state = BoardState()
    play(state)
    once = state.snapshot()
    for record in of_kind("signal"):
        state.add_signal(record)
    for record in of_kind("action"):
        state.add_action(record)
    twice = state.snapshot()
    assert {k: v for k, v in once.items() if k != "ts"} == {k: v for k, v in twice.items() if k != "ts"}


def test_a_signal_fills_in_a_profile_the_profile_table_never_delivered():
    state = BoardState()
    signal = next(s for s in of_kind("signal") if s["entity_id"] == "meera.iyer")
    state.add_signal(signal)
    state.add_action(mock.decide(BY_ID["meera.iyer"], signal))
    profile = state.snapshot()["incidents"][0]["profile"]
    assert profile["display_name"] == "Meera Iyer" and set(profile) == set(PROFILE_FIELDS)


def test_reset_clears_the_page_for_the_next_morning():
    state = BoardState()
    play(state)
    state.reset()
    snap = state.snapshot()
    assert snap["incidents"] == [] and snap["funnel"]["logs"] == 0 and snap["office_clock"] == "" and snap["intel"] == []


def test_errors_are_published_and_cleared():
    state = BoardState()
    state.record_error("SASL_AUTHENTICATION_FAILED", "Kafka rejected the API key.")
    assert state.snapshot()["connection_error"]["code"] == "SASL_AUTHENTICATION_FAILED"
    state.clear_error()
    assert state.snapshot()["connection_error"] is None


def test_odd_records_are_dropped_or_left_out_of_the_counts():
    state = BoardState()
    state.update_profile({"display_name": "nobody"})
    state.update_intel({"category": "no address"})
    state.count_event("some_other_topic", {"office_clock": "09:00"})
    state.add_action({"entity_id": "x", "office_clock": "09:00", "signals": "THREAT_HIT", "decision": "PANIC"})
    snap = state.snapshot()
    assert sum(snap["tally"].values()) == 0 and snap["incidents"] == [] and snap["intel"] == [] and snap["funnel"]["logs"] == 0


def test_snapshot_serializes_with_avro_timestamps():
    state = BoardState()
    state.add_signal({**of_kind("signal")[0], "window_start": datetime(2026, 12, 12, 9, 0)})
    json.dumps(state.snapshot(), default=str)


# ---- the Lightning Tables feed -------------------------------------------------


class FakeLightning:
    """Stands in for LightningClient: answers each table from the mock morning, or raises."""

    def __init__(self, failing: dict[str, LightningError] | None = None) -> None:
        self.failing = failing or {}
        self.queries: list[str] = []
        self.tables = {
            "security_actions": of_kind("action"),
            "entity_signals": of_kind("signal"),
            "entity_features": of_kind("features"),
            "entity_profile": of_kind("profile"),
            "threat_intel": of_kind("intel"),
        }

    def query(self, sql: str) -> list[dict]:
        self.queries.append(sql)
        table = sql.split("`")[1]
        if table in self.failing:
            raise self.failing[table]
        return self.tables[table]


def test_polling_lightning_tables_builds_the_same_page_as_the_live_feed():
    state, client, missing = BoardState(), FakeLightning(), set()
    lightning_feed.poll_once(state, client, 0, missing)
    polled, played = state.snapshot(), full_morning()
    assert len(client.queries) == 5 and all(sql.startswith("SELECT ") for sql in client.queries)
    for part in ("incidents", "ignored", "pending", "tally", "intel"):
        assert polled[part] == played[part], part
    # Logs are counted from entity_features.events, so the last, still-open window is not in yet.
    closed = sum(1 for minute, kind, _ in EVENTS if kind == "raw" and minute < 11 * 60 + 45)
    assert polled["funnel"] == {**played["funnel"], "logs": closed} and closed < played["funnel"]["logs"]
    assert polled["office_clock"] == "11:44" and polled["missing_tables"] == [] and polled["live"]


def test_slower_tables_are_polled_less_often():
    client = FakeLightning()
    lightning_feed.poll_once(BoardState(), client, 1, set())
    assert [sql.split("`")[1] for sql in client.queries] == ["security_actions", "entity_signals"]


def test_a_table_without_a_lightning_table_is_named_not_treated_as_a_fault():
    state, missing = BoardState(), set()
    client = FakeLightning({"security_actions": LightningError("HTTP 404", 404)})
    lightning_feed.poll_once(state, client, 0, missing)
    snap = state.snapshot()
    assert snap["missing_tables"] == ["security_actions"] and snap["connection_error"] is None
    assert snap["incidents"] == [] and len(snap["pending"]) == len(of_kind("signal"))
    client.failing.clear()
    lightning_feed.poll_once(state, client, 0, missing)
    assert state.snapshot()["missing_tables"] == [] and len(state.snapshot()["incidents"]) == 4


def test_a_rejected_key_is_reported_and_cleared_when_it_works_again():
    state, missing = BoardState(), set()
    client = FakeLightning({"entity_profile": LightningError("HTTP 401: The Global API key was rejected.", 401)})
    lightning_feed.poll_once(state, client, 0, missing)
    error = state.snapshot()["connection_error"]
    assert error["code"] == "LIGHTNING_HTTP_401" and "entity_profile" in error["detail"]
    client.failing.clear()
    lightning_feed.poll_once(state, client, 0, missing)
    assert state.snapshot()["connection_error"] is None


def test_an_emptied_table_empties_the_page():
    state, client, missing = BoardState(), FakeLightning(), set()
    lightning_feed.poll_once(state, client, 0, missing)
    client.tables = {table: [] for table in client.tables}  # `uv run pipeline --reset`
    lightning_feed.poll_once(state, client, 0, missing)
    snap = state.snapshot()
    assert snap["incidents"] == [] and snap["funnel"] == {"logs": 0, "signals": 0, "need_human": 0, "entities": 0}


def test_the_chart_is_a_key_lookup_on_the_features_table():
    asked = []
    lookup = lightning_feed.activity_lookup(type("Client", (), {"query": lambda self, sql: asked.append(sql) or [{"office_clock": "09:04"}]})())
    assert lookup("meera.iyer") == [{"office_clock": "09:04"}]
    assert asked[0].endswith("FROM `entity_features` WHERE entity_id = 'meera.iyer'")
    wanted = asked[0].split("SELECT ")[1].split(" FROM")[0].split(", ")
    assert set(wanted) <= set(selected(pipeline_sql("03")))


def test_the_activity_endpoint_uses_the_lookup_it_is_given_and_only_for_known_entities():
    state = BoardState()
    play(state)
    asked = []
    client = TestClient(create_app(state, source="lightning", activity_lookup=lambda entity: asked.append(entity) or [{"office_clock": "10:04"}, {"office_clock": "09:04"}]))
    reply = client.get("/api/entity/meera.iyer/activity").json()
    assert asked == ["meera.iyer"] and reply["served_by"] == "lightning" and reply["millis"] >= 0
    assert [row["office_clock"] for row in reply["rows"]] == ["09:04", "10:04"]
    assert client.get("/api/entity/x' OR '1'='1/activity").status_code == 404 and asked == ["meera.iyer"]
    from_memory = TestClient(create_app(state, mock=True)).get("/api/entity/10.0.5.23/activity").json()
    assert from_memory["served_by"] == "mock" and len(from_memory["rows"]) == 45


def test_query_api_rows_get_their_names_and_types_back():
    payload = {
        "result": {
            "schema": {"columns": [{"name": "entity_id", "type": "STRING"}, {"name": "events", "type": "BIGINT NOT NULL"},
                                   {"name": "download_mb", "type": "DOUBLE"}, {"name": "privileged", "type": "BOOLEAN"},
                                   {"name": "login_country", "type": "VARCHAR(2147483647)"}]},
            "data": [["meera.iyer", "12", "1500.0", "false", None]],
        }
    }
    assert rows_from(payload) == [{"entity_id": "meera.iyer", "events": 12, "download_mb": 1500.0, "privileged": False, "login_country": None}]
    assert rows_from({"result": {}}) == [] and convert("abc", "INT") == "abc" and convert(7, "BIGINT") == 7


def test_the_cluster_id_comes_from_the_endpoint_deploy_wrote():
    endpoint = "https://mcp.us-east-1.aws.confluent.cloud/mcp/v1/context-engine/organizations/o-1/environments/env-abc123/kafka-clusters/lkc-9x8y7z"
    assert cluster_id(endpoint) == "lkc-9x8y7z"


# ---- the one write: adding to threat intel ---------------------------------------


def test_the_button_adds_an_address_and_the_incident_shows_it():
    state = BoardState()
    play(state)
    client = TestClient(create_app(state, mock=True))
    reply = client.post("/api/threat-intel", json={"indicator": f" {LEAK_DESTINATION} ", "category": "exfiltration drop site"})
    assert reply.status_code == 200 and reply.json()["added_by"] == "analyst (dashboard)"
    snap = state.snapshot()
    assert LEAK_DESTINATION in {row["indicator"] for row in snap["intel"]}
    leak = next(i for i in snap["incidents"] if i["entity_id"] == "10.0.5.31")
    assert leak["destination_intel"]["category"] == "exfiltration drop site"
    assert state.intel_map()[LEAK_DESTINATION]["category"] == "exfiltration drop site"  # what the mock agent reads next


def test_the_button_refuses_anything_that_is_not_an_address():
    state = BoardState()
    client = TestClient(create_app(state, mock=True))
    assert client.post("/api/threat-intel", json={"indicator": "'; DROP TABLE"}).status_code == 400
    assert state.snapshot()["intel"] == []


def test_healthz_says_where_the_page_reads_from():
    state = BoardState()
    state.set_missing(["threat_intel"])
    assert TestClient(create_app(state, source="lightning")).get("/healthz").json() == {
        "status": "ok", "mock": False, "live": False, "source": "lightning", "office_clock": "",
        "funnel": {"logs": 0, "signals": 0, "need_human": 0, "entities": 0},
        "tally": dict.fromkeys(DECISIONS, 0), "incidents": 0, "missing_tables": ["threat_intel"], "connection_error": None,
    }
    assert TestClient(create_app(state, mock=True)).get("/healthz").json()["source"] == "mock"
