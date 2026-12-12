"""``pipeline`` — build the detection and agent pipeline from the files in ``pipeline/``.

  uv run pipeline            # submit the seven statements in order
  uv run pipeline --reset    # stop and drop what an earlier run built, then build again
  uv run pipeline --drop     # stop and drop only
  uv run pipeline --dry-run  # print the statements

In order: security_events (the common schema), the normalising INSERT that maps the Palo Alto,
Cisco and identity logs into it, entity_features (windows + anomaly detection), entity_signals (the
windows worth judging, with the entity profile), the cyber_llm model, the cyber_sentinel agent, and
security_actions (the agent's decision per signal). You can paste the same files into a Flink SQL
workspace instead.

The INSERT and the three CREATE TABLE AS statements keep running; that is the pipeline. Start
`uv run log-sim` after this, so the detector sees the quiet start of the morning and the three
log sources are read in step.
"""

from __future__ import annotations

import argparse
import sys
import time

import requests

from cyberhouse import config
from cyberhouse.setup_tables import FINISHED, FlinkStatements, label_for, statement_from_file

PIPELINE_DIR = config.ROOT / "pipeline"
STATEMENT_PREFIX = "cyberhouse-pipeline-"

# Dropped in this order: readers before what they read.
DROPS = (
    "DROP TABLE IF EXISTS `security_actions`",
    "DROP AGENT IF EXISTS `cyber_sentinel`",
    "DROP MODEL IF EXISTS `cyber_llm`",
    "DROP TABLE IF EXISTS `entity_signals`",
    "DROP TABLE IF EXISTS `entity_features`",
    "DROP TABLE IF EXISTS `security_events`",
)


def pipeline_files() -> list[tuple[str, str]]:
    """(statement name, SQL) for every file in pipeline/, in name order."""
    return [
        (STATEMENT_PREFIX + label_for(path.name), statement_from_file(path.read_text(encoding="utf-8")))
        for path in sorted(PIPELINE_DIR.glob("*.sql"))
    ]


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


def build(flink: FlinkStatements) -> bool:
    for name, sql in pipeline_files():
        delete_statement(flink, name)  # a finished or failed statement from an earlier run holds the name
        try:
            flink.submit("", sql, name=name)
        except (RuntimeError, requests.RequestException) as error:
            print(f"  x  {name}: submit failed: {error}")
            return False
        phase, detail = wait_started(flink, name)
        if phase not in ("RUNNING", "COMPLETED"):
            print(f"  x  {name}: {phase}: {detail[:800] or 'no detail returned'}")
            if "already exists" in detail.lower():
                print("     An earlier run built this. Use `uv run pipeline --reset` to rebuild.")
            return False
        print(f"  ok {name}: {phase}")
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the Cyberhouse detection and agent pipeline")
    parser.add_argument("--reset", action="store_true", help="Stop and drop the pipeline first, then build it")
    parser.add_argument("--drop", action="store_true", help="Stop and drop the pipeline, and build nothing")
    parser.add_argument("--dry-run", action="store_true", help="Print the statements without submitting them")
    args = parser.parse_args()

    if args.dry_run:
        for name, sql in pipeline_files():
            print(f"-- {name}\n{sql};\n")
        return

    flink = FlinkStatements(config.load(config.FLINK_KEYS))
    if args.reset or args.drop:
        print("Dropping the pipeline...")
        if not drop(flink):
            sys.exit("Could not drop everything (see above).")
        if args.drop:
            return
    print("Building the pipeline...")
    if not build(flink):
        sys.exit("Stopped at the first failure.")
    print("The pipeline is running. Start the logs with `uv run log-sim`, then query `security_actions`.")


if __name__ == "__main__":
    main()
