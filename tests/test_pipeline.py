"""The pipeline SQL stays consistent with the tables it reads, with itself, and with the Python rules."""

import re

from helpers import declared_columns, output_name, pipeline_sql, selected, source_columns, split_top_level

from cyberhouse import detection
from cyberhouse.entities import DECISIONS, ENTITIES, minutes
from cyberhouse.pipeline import DROPS, pipeline_files
from cyberhouse.simulator import DEFAULT_START, START_ALIGN_SEC, WINDOW_SEC

EVENT_COLUMNS = declared_columns(pipeline_sql("01"))
RAW = {"raw_paloalto": "01-source-raw-paloalto.sql", "raw_cisco": "02-source-raw-cisco.sql", "raw_identity": "03-source-raw-identity.sql"}


def test_seven_statements_in_order_each_one_statement():
    names = [name for name, _ in pipeline_files()]
    assert [n.split("pipeline-")[1][:2] for n in names] == ["01", "02", "03", "04", "05", "06", "07"]
    assert all(re.fullmatch(r"[a-z0-9-]+", name) for name in names)
    assert all(not statement.endswith(";") for _, statement in pipeline_files())
    assert all(len(re.findall(r"^(?:CREATE|INSERT) ", statement, flags=re.MULTILINE)) == 1 for _, statement in pipeline_files())


def test_each_vendor_is_mapped_to_every_column_of_the_common_schema_in_order():
    body = pipeline_sql("02").split("INSERT INTO `security_events`")[1]
    segments = body.split("UNION ALL")
    assert len(segments) == len(RAW)
    for segment in segments:
        table = re.search(r"FROM `(\w+)`", segment).group(1)
        expressions = split_top_level(segment[segment.index("SELECT") + len("SELECT") : segment.index("\nFROM")])
        assert [output_name(expression) for expression in expressions] == EVENT_COLUMNS
        # What each expression reads (everything before its AS alias) must be a column of that vendor's table.
        read = " ".join(re.sub(r"\bAS\s+\w+$", "", expression) for expression in expressions)
        every_raw_column = {column for filename in RAW.values() for column in source_columns(filename)}
        assert {word for word in re.findall(r"\b[a-z_]+\b", read) if word in every_raw_column} <= set(source_columns(RAW[table]))


def test_features_read_only_columns_the_common_schema_has():
    windowed = pipeline_sql("03").split("WITH windowed AS (")[1].split("FROM TABLE(TUMBLE")[0]
    candidates = set(EVENT_COLUMNS) | {"src", "dst", "dport", "user_id", "event_type", "source_ip", "bytes_sent"}
    used = {word for word in re.findall(r"\b[a-z_]+\b", re.sub(r"\bAS \w+", "", windowed)) if word in candidates}
    assert used <= set(EVENT_COLUMNS)
    assert "TABLE `security_events`, DESCRIPTOR(event_time)" in pipeline_sql("03")


def test_signals_read_only_columns_features_and_profiles_have():
    text = pipeline_sql("04")
    assert set(re.findall(r"\bf\.(\w+)", text)) <= set(selected(pipeline_sql("03")))
    assert set(re.findall(r"\bp\.(\w+)", text)) <= set(source_columns("04-source-entity-profile.sql"))


def test_actions_read_only_columns_signals_have():
    assert set(re.findall(r"\bs\.(\w+)", pipeline_sql("07"))) <= set(selected(pipeline_sql("04")))


def test_agent_and_model_names_line_up():
    assert "CREATE MODEL IF NOT EXISTS `cyber_llm`" in pipeline_sql("05")
    assert "USING MODEL `cyber_llm`" in pipeline_sql("06")
    assert "CREATE AGENT IF NOT EXISTS `cyber_sentinel`" in pipeline_sql("06")
    assert "'cyber_sentinel'," in pipeline_sql("07")


def test_agent_prompt_has_no_unescaped_quote_and_names_every_decision_and_signal():
    text = pipeline_sql("06")
    prompt = text[text.index("USING PROMPT '") + len("USING PROMPT '") : text.rindex("'\nWITH")]
    assert "'" not in prompt
    assert all(decision in prompt for decision in DECISIONS)
    assert {decision for entity in ENTITIES for decision in entity.expected_decisions} == set(DECISIONS)
    signal_names = set(re.findall(r"THEN '([A-Z_]+)' END", pipeline_sql("04")))
    assert len(signal_names) == 13 and all(name in prompt for name in signal_names)


def test_every_object_the_pipeline_creates_is_dropped():
    created = set(re.findall(r"CREATE (?:TABLE(?: IF NOT EXISTS)?|MODEL IF NOT EXISTS|AGENT IF NOT EXISTS) `(\w+)`", "".join(s for _, s in pipeline_files())))
    assert created == {drop.split("`")[1] for drop in DROPS}


def test_thresholds_are_the_same_in_sql_and_python():
    signals, features = pipeline_sql("04"), pipeline_sql("03")
    for column, value in (
        ("login_failures", detection.FAILED_LOGINS_MIN),
        ("mfa_denied", detection.MFA_DENIED_MIN),
        ("download_mb", detection.BULK_DOWNLOAD_MB),
        ("distinct_dst_ports", detection.PORT_SCAN_PORTS),
        ("distinct_internal_dsts", detection.FANOUT_HOSTS),
        ("mb_out_external", detection.HIGH_OUTBOUND_MB),
    ):
        assert signals.count(f"f.{column} >= {value}") == 2  # once for the name, once in the WHERE
    assert f"mb_out_external >= {detection.SPIKE_FLOOR_MB} THEN true" in features
    assert f"bytes >= {detection.LARGE_TRANSFER_BYTES} THEN dst_ip" in features
    assert f"'minTrainingSize' VALUE {detection.TRAINING_WINDOWS}," in features
    assert f"INTERVAL '{WINDOW_SEC}' SECOND" in features
    assert f"window_start), {START_ALIGN_SEC}) = 0" in signals
    assert detection.RECHECK_EVERY_WINDOWS * WINDOW_SEC == START_ALIGN_SEC


def test_python_signal_order_matches_the_sql():
    in_sql = re.findall(r"THEN '([A-Z_]+)' END", pipeline_sql("04"))
    everything_on = {
        "login_failures": 99, "mfa_denied": 99, "login_country": "ZZ", "login_device": "ZZ", "api_keys_created": 1,
        "roles_granted": 1, "audit_disabled": 1, "download_mb": 9e9, "distinct_dst_ports": 99, "distinct_internal_dsts": 99,
        "is_outbound_spike": True, "mb_out_external": 9e9, "threat_hits": 1,
    }
    assert detection.signal_names(everything_on, ENTITIES[0]) == in_sql
    assert detection.IMMEDIATE | {"PORT_SCAN", "LATERAL_FANOUT", "HIGH_OUTBOUND"} == set(in_sql)


def test_the_morning_starts_early_enough_to_train_the_detector():
    first_scripted = min(minutes(step.start) for entity in ENTITIES for step in entity.script)
    quiet_windows = (first_scripted - minutes(DEFAULT_START)) // WINDOW_SEC  # one minute at the office per second
    assert quiet_windows > detection.TRAINING_WINDOWS
