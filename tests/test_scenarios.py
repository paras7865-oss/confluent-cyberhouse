"""The scripted morning produces the logs each scenario needs, and the SQL matches the code."""

from collections import Counter

from helpers import source_columns

from cyberhouse import config, intel
from cyberhouse.entities import BACKGROUND, BACKUP_PROVIDER, BY_ID, ENTITIES, EXFIL_DESTINATION, LEAK_DESTINATION, SCRIPTED, minutes, render_seed_sql
from cyberhouse.setup_tables import INTEL_SEED_FILE, SEED_FILE, TABLES, sql_files
from cyberhouse.simulator import CISCO, IDENTITY, KEY_FIELD, MB, PALOALTO, TOPICS, workday

EVENTS = [(minute, topic, event) for minute, events in workday() for topic, event in events]
TABLE_FILE = {PALOALTO: "01-source-raw-paloalto.sql", CISCO: "02-source-raw-cisco.sql", IDENTITY: "03-source-raw-identity.sql"}


def of(entity_id: str, topic: str) -> list[tuple[int, dict]]:
    return [(minute, e) for minute, t, e in EVENTS if t == topic and e[KEY_FIELD[topic]] == entity_id]


def test_same_seed_same_events():
    assert list(workday("08:00", "08:30", 1)) == list(workday("08:00", "08:30", 1))
    assert list(workday("08:00", "08:30", 1)) != list(workday("08:00", "08:30", 2))


def test_every_event_has_exactly_its_table_columns():
    for topic in TOPICS:
        event = next(e for _, t, e in EVENTS if t == topic)
        assert [*event, "event_time"] == source_columns(TABLE_FILE[topic])


def test_every_entity_logs_only_through_its_own_source():
    topic_of = {"paloalto": PALOALTO, "cisco": CISCO, "identity": IDENTITY}
    seen = {(e[KEY_FIELD[topic]], topic) for _, topic, e in EVENTS}
    assert seen == {(entity.entity_id, topic_of[entity.log_source]) for entity in ENTITIES}


def test_every_host_has_background_traffic_every_minute():
    for entity in (e for e in ENTITIES if e.is_host):
        topic = PALOALTO if entity.log_source == "paloalto" else CISCO
        assert {minute for minute, _ in of(entity.entity_id, topic)} == set(range(minutes("08:00"), minutes("11:45") + 1))


def test_meera_is_taken_over_step_by_step():
    kinds = [(minute, e["event_type"], e["country"]) for minute, e in of("meera.iyer", IDENTITY) if e["event_type"] != "DATA_DOWNLOAD"]
    assert kinds[0] == (minutes("08:12"), "LOGIN_SUCCESS", "IN")
    assert Counter(kind for _, kind, country in kinds if country == "RO") == {
        "LOGIN_FAILURE": 20, "MFA_DENIED": 4, "MFA_APPROVED": 1, "LOGIN_SUCCESS": 1, "API_KEY_CREATED": 1,
    }
    takeover = [minute for minute, kind, country in kinds if country == "RO"]
    assert takeover == sorted(takeover)
    bulk = [e["bytes"] for minute, e in of("meera.iyer", IDENTITY) if e["event_type"] == "DATA_DOWNLOAD" and e["country"] == "RO"]
    assert len(bulk) == 10 and all(size == 300 * MB for size in bulk)


def test_vikram_mistypes_his_password_inside_one_window():
    rows = [(minute, e["event_type"]) for minute, e in of("vikram.nair", IDENTITY)]
    assert [kind for _, kind in rows] == ["LOGIN_FAILURE"] * 3 + ["LOGIN_SUCCESS"]
    assert {(minute - minutes("08:00")) // 5 for minute, _ in rows} == {13}


def test_the_backup_and_the_exfiltration_go_to_different_places():
    backup = [e for _, e in of("10.0.9.10", CISCO) if e["bytes"] > 100 * MB]
    assert {e["dst_ip"] for e in backup} == {BACKUP_PROVIDER} and len(backup) == 30
    exfil = [e for _, e in of("10.0.5.23", PALOALTO) if e["bytes_sent"] > 100 * MB]
    assert {e["dst"] for e in exfil} == {EXFIL_DESTINATION} and len(exfil) == 20
    assert BACKUP_PROVIDER in BY_ID["10.0.9.10"].expected_behaviour
    assert EXFIL_DESTINATION not in BY_ID["10.0.5.23"].expected_behaviour


def test_the_slow_leak_goes_somewhere_threat_intel_does_not_know_yet():
    leak = [e for _, e in of("10.0.5.31", PALOALTO) if e["bytes_sent"] > 100 * MB]
    assert {e["dst"] for e in leak} == {LEAK_DESTINATION} and len(leak) == 45
    known = {row["indicator"] for row in intel.SEED}
    assert EXFIL_DESTINATION in known and LEAK_DESTINATION not in known and BACKUP_PROVIDER not in known


def test_the_workstation_tries_only_smb_and_rdp_and_the_scanner_tries_everything():
    workstation = [e for minute, e in of("10.0.5.23", PALOALTO) if minutes("10:30") <= minute < minutes("10:45") and e["dst"].startswith("10.0.") and e["dst"] != "10.0.1.10"]
    assert len(workstation) == 15 * 8 and {e["dport"] for e in workstation} <= {445, 3389, 22, 5985}
    assert 0.5 < sum(e["action"] == "deny" for e in workstation) / len(workstation) < 0.9
    scanner = [e for minute, e in of("10.0.2.5", CISCO) if minutes("09:45") <= minute < minutes("10:15") and e["dst_ip"] != "10.0.1.10" and e["dst_ip"].startswith("10.0.")]
    assert len({e["dst_port"] for e in scanner}) > 100


def test_only_the_palo_alto_feed_reports_a_threat():
    threats = [e for _, t, e in EVENTS if t == PALOALTO and e["log_type"] == "THREAT"]
    assert len(threats) == 1 and threats[0]["src"] == "10.0.5.23" and threats[0]["threat_name"]


def test_control_entities_do_nothing_scripted():
    assert [e["event_type"] for _, e in of("rohan.das", IDENTITY) if e["event_type"] != "DATA_DOWNLOAD"] == ["LOGIN_SUCCESS"]
    assert not BY_ID["rohan.das"].script and BY_ID["rohan.das"].expected_decisions == ()


def test_the_rest_of_the_organisation_is_ordinary():
    assert (len(SCRIPTED), len(BACKGROUND)) == (9, 71) and len({e.display_name for e in ENTITIES}) == 80
    assert all(not e.script and e.expected_decisions == () and e.explains is None for e in BACKGROUND)
    assert all(e.morning_login and "08:00" < e.morning_login < "09:00" for e in BACKGROUND if not e.is_host)
    quiet_ids = {e.entity_id for e in BACKGROUND}
    for _, topic, event in EVENTS:
        if event[KEY_FIELD[topic]] not in quiet_ids:
            continue
        if topic == IDENTITY:
            assert event["event_type"] in ("LOGIN_SUCCESS", "DATA_DOWNLOAD") and event["country"] == "IN" and event["bytes"] <= 30 * MB
        else:
            sent = event["bytes_sent"] if topic == PALOALTO else event["bytes"]
            assert sent <= 20 * MB and event.get("action", event.get("acl_action")) in ("allow", "permit")


def test_seed_file_matches_the_profiles():
    assert (config.SQL_DIR / SEED_FILE).read_text(encoding="utf-8") == render_seed_sql()
    assert render_seed_sql().count("\n  ('") == len(ENTITIES) == 80
    assert len(source_columns("04-source-entity-profile.sql")) == 9
    assert (config.SQL_DIR / INTEL_SEED_FILE).read_text(encoding="utf-8") == intel.render_seed_sql()
    assert tuple(source_columns("06-source-threat-intel.sql")) == intel.COLUMNS


def test_sql_files_run_in_dependency_order():
    names = [name for name, _ in sql_files()]
    assert names == sorted(names) and names.index("04-source-entity-profile.sql") < names.index(SEED_FILE)
    assert names[-1] == INTEL_SEED_FILE
    assert all(not sql.endswith(";") for _, sql in sql_files())
    assert all(any(f"`{table}`" in sql for _, sql in sql_files()) for table in TABLES)
