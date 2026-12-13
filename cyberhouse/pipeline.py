"""``pipeline`` — build the detection and agent pipeline from the files in ``pipeline/``.

  uv run pipeline             # submit the nine statements in order
  uv run pipeline --reset     # stop and drop what an earlier run built, then build again
  uv run pipeline --drop      # stop and drop only
  uv run pipeline --no-tools  # the agent without its Lightning lookup (skips the connection and the tool)
  uv run pipeline --dry-run   # print the statements, secrets masked

In order: security_events (the common schema), the normalising INSERT that maps the Palo Alto,
Cisco and identity logs into it, entity_features (windows + anomaly detection), entity_signals (the
windows worth judging, with the entity profile), the cyber_llm model, the connection to the
Real-Time Context Engine and the lightning_lookup tool on it, the cyber_sentinel agent, and
security_actions (the agent's decision per signal). You can paste the same files into a Flink SQL
workspace instead.

The agent's lookups read Lightning Tables, so enable them on `threat_intel` and `security_actions`
(Console -> Topics -> + Enable) after this and before starting the logs. `--no-tools` is the
fallback if MCP tools are not available to your organization: the agent then decides from the
profile and the running totals alone.

The INSERT and the three CREATE TABLE AS statements keep running; that is the pipeline. Start
`uv run log-sim` after this, so the detector sees the quiet start of the morning and the three
log sources are read in step.
"""

from __future__ import annotations

import argparse
import re
import sys
import time

import requests

from cyberhouse import config
from cyberhouse.setup_tables import FINISHED, FlinkStatements, label_for, statement_from_file

PIPELINE_DIR = config.ROOT / "pipeline"
STATEMENT_PREFIX = "cyberhouse-pipeline-"

TOOL_FILES = ("06-connection-lightning", "07-tool-lightning-lookup")  # skipped by --no-tools
PLACEHOLDER = re.compile(r"\$\{([A-Z_]+)\}")
LOOKUPS_BLOCK = re.compile(r"^\[LOOKUPS\]\n.*?^\[/LOOKUPS\]\n\n?", flags=re.MULTILINE | re.DOTALL)
LOOKUPS_MARKER = re.compile(r"^\[/?LOOKUPS\]\n", flags=re.MULTILINE)
USING_TOOLS = re.compile(r"^USING TOOLS .*\n", flags=re.MULTILINE)

# Dropped in this order: readers before what they read.
DROPS = (
    "DROP TABLE IF EXISTS `security_actions`",
    "DROP AGENT IF EXISTS `cyber_sentinel`",
    "DROP TOOL IF EXISTS `lightning_lookup`",
    "DROP CONNECTION IF EXISTS `cyber_rtce`",
    "DROP MODEL IF EXISTS `cyber_llm`",
    "DROP TABLE IF EXISTS `entity_signals`",
    "DROP TABLE IF EXISTS `entity_features`",
    "DROP TABLE IF EXISTS `security_events`",
)


def render(sql: str, tools: bool = True) -> str:
    """The agent statement with or without its tool. Other statements pass through unchanged."""
    if tools:
        return LOOKUPS_MARKER.sub("", sql)
    return USING_TOOLS.sub("", LOOKUPS_BLOCK.sub("", sql))


def pipeline_files(tools: bool = True) -> list[tuple[str, str]]:
    """(statement name, SQL) for every file in pipeline/, in name order. ${...} values are not filled in."""
    return [
        (STATEMENT_PREFIX + label_for(path.name), render(statement_from_file(path.read_text(encoding="utf-8")), tools))
        for path in sorted(PIPELINE_DIR.glob("*.sql"))
        if tools or label_for(path.name) not in TOOL_FILES
    ]


def fill_secrets(sql: str) -> str:
    """Replace ${NAME} with the value from .env, or exit naming what is missing."""
    names = set(PLACEHOLDER.findall(sql))
    if not names:
        return sql
    values = config.load(tuple(sorted(names)))
    return PLACEHOLDER.sub(lambda match: values[match.group(1)].replace("'", "''"), sql)


def delete_statement(flink: FlinkStatements, name: str, timeout: int = 60) -> None:
    """Stop and delete a statement by name, and wait until it is gone. A missing one is fine."""
    requests.delete(f"{flink.base}/{name}", auth=flink.auth, timeout=30)
    deadline = time.time() + timeout
    while time.time() < deadline:
        if requests.get(f"{flink.base}/{name}", auth=flink.auth, timeout=30).status_code == 404:
            return
        time.sleep(2)


def wait_started(flink: FlinkStatements, name: str, timeout: int = 240) -> tuple[str, str]:
    """(phase, detail) once the statement is running or finished, or ("TIMEOUT", detail)."""
    deadline = time.time() + timeout
    detail = ""
    while time.time() < deadline:
        status = requests.get(f"{flink.base}/{name}", auth=flink.auth, timeout=30).json().get("status") or {}
        phase, detail = status.get("phase", "UNKNOWN"), (status.get("detail") or "").strip()
        if phase in FINISHED | {"RUNNING"}:
            return phase, detail
        time.sleep(2)
    return "TIMEOUT", detail


def drop(flink: FlinkStatements) -> bool:
    """Stop the pipeline's statements, then drop its tables, agent and model."""
    for name, _ in reversed(pipeline_files()):
        delete_statement(flink, name)
    ok = True
    for sql in DROPS:
        label = "drop-" + sql.split("`")[1].replace("_", "-")
        try:
            phase, detail = flink.wait_finished(flink.submit(label, sql))
        except (RuntimeError, requests.RequestException) as error:
            phase, detail = "FAILED", str(error)
        print(f"  {'ok' if phase == 'COMPLETED' else 'x '} {sql}" + ("" if phase == "COMPLETED" else f": {detail[:400]}"))
        ok = ok and phase == "COMPLETED"
    return ok


def build(flink: FlinkStatements, tools: bool = True) -> bool:
    for name, sql in pipeline_files(tools):
        delete_statement(flink, name)  # a finished or failed statement from an earlier run holds the name
        has_secret = bool(PLACEHOLDER.search(sql))
        try:
            flink.submit("", fill_secrets(sql), name=name)
        except (RuntimeError, requests.RequestException) as error:
            print(f"  x  {name}: submit failed: {error}")
            return False
        phase, detail = wait_started(flink, name)
        if phase not in ("RUNNING", "COMPLETED"):
            print(f"  x  {name}: {phase}: {detail[:800] or 'no detail returned'}")
            if "already exists" in detail.lower():
                print("     An earlier run built this. Use `uv run pipeline --reset` to rebuild.")
            return False
        if has_secret and phase == "COMPLETED":
            delete_statement(flink, name)  # the connection exists now; do not leave the secret in the history
        print(f"  ok {name}: {phase}")
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the Confluent Cyberhouse detection and agent pipeline")
    parser.add_argument("--reset", action="store_true", help="Stop and drop the pipeline first, then build it")
    parser.add_argument("--drop", action="store_true", help="Stop and drop the pipeline, and build nothing")
    parser.add_argument("--no-tools", action="store_true", help="Build the agent without its Lightning lookup tool")
    parser.add_argument("--dry-run", action="store_true", help="Print the statements without submitting them")
    args = parser.parse_args()
    tools = not args.no_tools

    if args.dry_run:
        for name, sql in pipeline_files(tools):
            print(f"-- {name}\n{sql};\n")  # ${...} stays as written: secrets are never printed
        return

    flink = FlinkStatements(config.load(config.FLINK_KEYS))
    if args.reset or args.drop:
        print("Dropping the pipeline...")
        if not drop(flink):
            sys.exit("Could not drop everything (see above).")
        if args.drop:
            return
    print("Building the pipeline...")
    if not build(flink, tools):
        sys.exit("Stopped at the first failure.")
    if tools:
        print(
            "The pipeline is running. Next, in the Console (Topics -> + Enable), enable a Lightning Table on\n"
            "  entity_profile, threat_intel, entity_features, entity_signals and security_actions.\n"
            "The agent looks up threat_intel and security_actions; the dashboard reads all five.\n"
            "Then start the logs with `uv run log-sim`."
        )
    else:
        print("The pipeline is running without the agent's Lightning lookup. Start the logs with `uv run log-sim`.")


if __name__ == "__main__":
    main()
