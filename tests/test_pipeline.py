"""The pipeline SQL stays consistent with the tables it reads, with itself, and with the Python rules."""

import re

from helpers import declared_columns, output_name, pipeline_sql, selected, source_columns, split_top_level

from cyberhouse import detection
from cyberhouse.entities import DECISIONS, ENTITIES, minutes
from cyberhouse.pipeline import DROPS, PLACEHOLDER, TOOL_FILES, fill_secrets, pipeline_files, render
from cyberhouse.simulator import DEFAULT_START, START_ALIGN_SEC, WINDOW_SEC

EVENT_COLUMNS = declared_columns(pipeline_sql("01"))
RAW = {"raw_paloalto": "01-source-raw-paloalto.sql", "raw_cisco": "02-source-raw-cisco.sql", "raw_identity": "03-source-raw-identity.sql"}


def test_nine_statements_in_order_each_one_statement():
    names = [name for name, _ in pipeline_files()]
    assert [n.split("pipeline-")[1][:2] for n in names] == ["01", "02", "03", "04", "05", "06", "07", "08", "09"]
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
        read = " ".join(re.sub(r"\bAS\s+`?\w+`?$", "", expression) for expression in expressions)
        every_raw_column = {column for filename in RAW.values() for column in source_columns(filename)}
        assert {word for word in re.findall(r"\b[a-z_]+\b", read) if word in every_raw_column} <= set(source_columns(RAW[table]))


def test_features_read_only_columns_the_common_schema_has():
    windowed = pipeline_sql("03").split("WITH windowed AS (")[1].split("FROM TABLE(TUMBLE")[0]
    candidates = set(EVENT_COLUMNS) | {"src", "dst", "dport", "user_id", "event_type", "source_ip", "bytes_sent"}
    used = {word for word in re.findall(r"\b[a-z_]+\b", re.sub(r"\bAS `?\w+`?", "", windowed)) if word in candidates}
    assert used <= set(EVENT_COLUMNS)
    assert "TABLE `security_events`, DESCRIPTOR(event_time)" in pipeline_sql("03")


def test_signals_read_only_columns_features_and_profiles_have():
    text = pipeline_sql("04")
    assert set(re.findall(r"\bf\.(\w+)", text)) <= set(selected(pipeline_sql("03")))
    assert set(re.findall(r"\bp\.(\w+)", text)) <= set(source_columns("04-source-entity-profile.sql"))


def test_actions_read_only_columns_signals_have():
    assert set(re.findall(r"\bs\.(\w+)", pipeline_sql("09"))) <= set(selected(pipeline_sql("04")))


def test_agent_and_model_names_line_up():
    assert "CREATE MODEL IF NOT EXISTS `cyber_llm`" in pipeline_sql("05")
    assert "CREATE CONNECTION IF NOT EXISTS `cyber_rtce`" in pipeline_sql("06")
    assert "USING CONNECTION `cyber_rtce`" in pipeline_sql("07")
    assert "CREATE TOOL IF NOT EXISTS `lightning_lookup`" in pipeline_sql("07")
    assert "USING MODEL `cyber_llm`" in pipeline_sql("08")
    assert "USING TOOLS `lightning_lookup`" in pipeline_sql("08")
    assert "CREATE AGENT IF NOT EXISTS `cyber_sentinel`" in pipeline_sql("08")
    assert "'cyber_sentinel'," in pipeline_sql("09")


def agent_prompt(tools: bool = True) -> str:
    text = render(pipeline_sql("08"), tools)
    end = text.rindex("'\nUSING TOOLS") if tools else text.rindex("'\nWITH")
    return text[text.index("USING PROMPT '") + len("USING PROMPT '") : end]


def test_agent_prompt_has_no_unescaped_quote_and_names_every_decision_and_signal():
    prompt = agent_prompt()
    assert "'" not in prompt.replace("''", "")  # a quote inside the prompt is doubled
    assert all(decision in prompt for decision in DECISIONS)
    assert {decision for entity in ENTITIES for decision in entity.expected_decisions} == set(DECISIONS)
    signal_names = set(re.findall(r"THEN '([A-Z_]+)' END", pipeline_sql("04")))
    assert len(signal_names) == 13 and all(name in prompt for name in signal_names)


def test_every_object_the_pipeline_creates_is_dropped():
    created = set(re.findall(r"^CREATE (?:TABLE|MODEL|AGENT|TOOL|CONNECTION)(?: IF NOT EXISTS)? `(\w+)`", "\n".join(s for _, s in pipeline_files()), flags=re.MULTILINE))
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
    assert f"`bytes` >= {detection.LARGE_TRANSFER_BYTES} THEN dst_ip" in features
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


# ---- the agent's Lightning lookups, and the fallback without them -------------


def test_the_agent_looks_up_tables_that_exist_with_columns_they_have():
    prompt = agent_prompt()
    lookups = re.findall(r"query: SELECT (.+?) FROM (\w+) WHERE (\w+) = ''<", prompt)
    assert [(table, key) for _, table, key in lookups] == [("security_actions", "entity_id"), ("threat_intel", "indicator")]
    columns = {"security_actions": selected(pipeline_sql("09")), "threat_intel": source_columns("06-source-threat-intel.sql")}
    for wanted, table, key in lookups:
        assert set(wanted.split(", ")) | {key} <= set(columns[table])
    assert "topic_name, query and max_result_rows" in prompt
    assert "'allowed_tools' = 'queryData'" in pipeline_sql("07")


def test_the_answer_format_has_a_line_for_every_parsed_column():
    prompt, actions = agent_prompt(), pipeline_sql("09")
    labels = re.findall(r"\}([A-Z][A-Za-z ]+):\\\*", actions)
    assert labels == ["Decision", "Attack Stage", "Reason", "Recommended Action", "Context Used"]
    assert all(f"\n{label}: [" in prompt for label in labels)
    assert "exactly these 5 labeled lines" in prompt
    assert prompt.count("\nContext Used: ") == 5  # the format line and the four examples


def test_no_tools_drops_the_connection_the_tool_and_every_mention_of_lookups():
    names = [name for name, _ in pipeline_files(tools=False)]
    assert len(names) == 7 and not any(label in name for name in names for label in TOOL_FILES)
    statements = "\n".join(statement for _, statement in pipeline_files(tools=False))
    assert "USING TOOLS" not in statements.split("CREATE AGENT")[1].split("CREATE TABLE")[0]
    plain = agent_prompt(tools=False)
    assert "queryData" not in plain and "LOOKUPS" not in plain and "STEP 1: cross out" in plain
    assert "[LOOKUPS]" not in agent_prompt() and "LOOKUPS: before deciding" in agent_prompt()
    assert "WITH ('max_iterations'" in render(pipeline_sql("08"), tools=False)


def test_secrets_are_placeholders_in_the_files_and_filled_only_on_submit(monkeypatch, tmp_path):
    connection = pipeline_sql("06")
    assert set(PLACEHOLDER.findall(connection)) == {"LIGHTNING_MCP_ENDPOINT", "LIGHTNING_API_KEY", "LIGHTNING_API_SECRET"}
    assert not any(PLACEHOLDER.search(statement) for name, statement in pipeline_files() if "06-" not in name)
    monkeypatch.setattr("cyberhouse.pipeline.config.load", lambda keys: {key: f"value-of-{key}" for key in keys})
    filled = fill_secrets(connection)
    assert "'username' = 'value-of-LIGHTNING_API_KEY'" in filled and not PLACEHOLDER.search(filled)
    assert fill_secrets("SELECT 1") == "SELECT 1"


def test_reserved_words_are_never_used_bare():
    """BYTES is a type name in Flink SQL, so a column called bytes must be in backticks wherever it appears."""
    for name, statement in pipeline_files():
        code = "\n".join(line.split("--")[0] for line in statement.splitlines())
        code = re.sub(r"'[^']*'", "''", code)  # string literals and comments do not count
        assert not re.search(r"(?<![`\w])(bytes|events)(?![`\w])", code), name
