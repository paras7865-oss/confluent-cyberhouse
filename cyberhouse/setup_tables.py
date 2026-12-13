"""``setup-tables`` — create the topics, tables and schemas, and seed the entity profiles.

Submits every file in ``sql/`` in name order through the Flink Statements REST API and waits for
each one to finish. Flink's CREATE TABLE creates the Kafka topic and registers its schema, so this
is the only setup the simulator needs.

`uv run deploy` runs this for you; run it yourself to re-create the tables or after editing sql/.

  uv run setup-tables               # create the raw log tables, entity_profile and threat_intel, and seed them
  uv run setup-tables --dry-run     # print the statements, submit nothing
  uv run setup-tables --drop        # drop the five tables (and their topics and schemas) first
  uv run setup-tables --write-seed  # re-render sql/05 and sql/07 from entities.py and intel.py

Every statement is IF NOT EXISTS or an upsert, so running it twice is safe.
"""

from __future__ import annotations

import argparse
import sys
import time

import requests

from cyberhouse import config
from cyberhouse import intel
from cyberhouse.entities import render_seed_sql

SEED_FILE = "05-seed-entity-profile.sql"
INTEL_SEED_FILE = "07-seed-threat-intel.sql"
TABLES = ("raw_paloalto", "raw_cisco", "raw_identity", "entity_profile", "threat_intel")
FINISHED = {"COMPLETED", "FAILED", "STOPPED"}
NEW_KEY_WAIT_SEC = 90


def strip_leading_comments(sql: str) -> str:
    rest = sql.lstrip()
    while rest.startswith("--"):
        _, _, rest = rest.partition("\n")
        rest = rest.lstrip()
    return rest


def statement_from_file(text: str) -> str:
    """A .sql file as one submittable statement: the trailing ';' is not part of it."""
    return text.strip().rstrip(";").strip()


def sql_files() -> list[tuple[str, str]]:
    """(file name, statement) for every file in sql/, in name order."""
    return [
        (path.name, statement_from_file(path.read_text(encoding="utf-8"))) for path in sorted(config.SQL_DIR.glob("*.sql"))
    ]


class FlinkStatements:
    """The Flink Statements REST API for one environment and compute pool."""

    def __init__(self, settings: dict[str, str]) -> None:
        self.settings = settings
        self.auth = (settings["FLINK_API_KEY"], settings["FLINK_API_SECRET"])
        self.base = (
            f"{config.flink_rest_endpoint(settings)}/sql/v1/organizations/{settings['CONFLUENT_ORGANIZATION_ID']}"
            f"/environments/{settings['CONFLUENT_ENVIRONMENT_ID']}/statements"
        )
        self._run = int(time.time())

    def submit(self, label: str, sql: str, name: str | None = None) -> str:
        name = name or f"cyberhouse-{label}-{self._run}"
        body = {
            "name": name,
            "spec": {
                "statement": sql,
                "compute_pool_id": self.settings["FLINK_COMPUTE_POOL_ID"],
                "properties": {
                    "sql.current-catalog": self.settings["CONFLUENT_ENVIRONMENT_NAME"],
                    "sql.current-database": self.settings["CONFLUENT_CLUSTER_NAME"],
                },
            },
        }
        # A key Terraform created seconds ago can be rejected until it has propagated.
        deadline = time.time() + NEW_KEY_WAIT_SEC
        while True:
            response = requests.post(self.base, json=body, auth=self.auth, timeout=30)
            if response.status_code not in (401, 403) or time.time() >= deadline:
                break
            time.sleep(5)
        if response.status_code >= 400:
            raise RuntimeError(f"HTTP {response.status_code}: {response.text[:600]}")
        return name

    def wait_finished(self, name: str, timeout: int = 240) -> tuple[str, str]:
        """(phase, detail) once the statement finishes, or ("TIMEOUT", detail)."""
        deadline = time.time() + timeout
        detail = ""
        while time.time() < deadline:
            status = requests.get(f"{self.base}/{name}", auth=self.auth, timeout=30).json().get("status") or {}
            phase, detail = status.get("phase", "UNKNOWN"), (status.get("detail") or "").strip()
            if phase in FINISHED:
                return phase, detail
            time.sleep(2)
        return "TIMEOUT", detail


def run(flink: FlinkStatements, label: str, sql: str) -> bool:
    try:
        name = flink.submit(label, sql)
    except (RuntimeError, requests.RequestException) as error:
        print(f"  x {label}: submit failed: {error}")
        return False
    phase, detail = flink.wait_finished(name)
    if phase == "COMPLETED":
        print(f"  ok {label}")
        return True
    print(f"  x {label}: {phase}: {detail[:600] or 'no detail returned'}")
    return False


def label_for(filename: str) -> str:
    """'01-source-raw-paloalto.sql' -> '01-source-raw-paloalto' (statement names allow a-z, 0-9, -)."""
    return filename.removesuffix(".sql").lower().replace("_", "-")


def statements_to_run(drop: bool = False) -> list[tuple[str, str]]:
    statements = sql_files()
    if drop:
        statements = [(f"00-drop-{table}", f"DROP TABLE IF EXISTS `{table}`") for table in TABLES] + statements
    return statements


def create_tables(drop: bool = False) -> bool:
    """Submit every statement in order, stopping at the first failure. Also what `uv run deploy` calls."""
    flink = FlinkStatements(config.load(config.FLINK_KEYS))
    print(f"Catalog {flink.settings['CONFLUENT_ENVIRONMENT_NAME']}, database {flink.settings['CONFLUENT_CLUSTER_NAME']}")
    return all(run(flink, label_for(filename), sql) for filename, sql in statements_to_run(drop))


def main() -> None:
    parser = argparse.ArgumentParser(description="Create the Confluent Cyberhouse topics and tables, and seed the profiles")
    parser.add_argument("--dry-run", action="store_true", help="Print the statements without submitting them")
    parser.add_argument("--drop", action="store_true", help="Drop the five tables first, for a clean start")
    parser.add_argument("--write-seed", action="store_true", help="Re-render the two seed files and exit")
    args = parser.parse_args()

    if args.write_seed:
        (config.SQL_DIR / SEED_FILE).write_text(render_seed_sql(), encoding="utf-8")
        (config.SQL_DIR / INTEL_SEED_FILE).write_text(intel.render_seed_sql(), encoding="utf-8")
        print(f"Wrote sql/{SEED_FILE} and sql/{INTEL_SEED_FILE}")
        return

    if args.dry_run:
        for filename, sql in statements_to_run(args.drop):
            print(f"-- {filename}\n{sql};\n")
        return

    if not create_tables(args.drop):
        sys.exit("Stopped at the first failure. Fix it and run `uv run setup-tables` again.")
    print("Done. Build the pipeline with `uv run pipeline`, then start the logs with `uv run log-sim`.")


if __name__ == "__main__":
    main()
