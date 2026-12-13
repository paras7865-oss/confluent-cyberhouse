"""``threat-intel`` — the list of known bad addresses, and a way to add to it while the demo runs.

`threat_intel` is an upsert table keyed by `indicator`, with a Lightning Table on it. The agent
looks an address up there, through its Lightning lookup tool, before it decides. Add an address
and the agent's next decision about traffic to it changes: the table is the agent's live context.

  uv run threat-intel list
  uv run threat-intel add 198.51.100.200 --category "exfiltration drop site" --note "Seen in the Q4 retail breaches"

`sql/07-seed-threat-intel.sql` is rendered from SEED here (`uv run setup-tables --write-seed`).
The dashboard's "Add to threat intel" button calls `add()` too.
"""

from __future__ import annotations

import argparse
import json
import sys

from cyberhouse import config
from cyberhouse.entities import EXFIL_DESTINATION

TOPIC = "threat_intel"
COLUMNS = ("indicator", "category", "note", "added_by")

SEED: tuple[dict, ...] = (
    {"indicator": EXFIL_DESTINATION, "category": "command-and-control server",
     "note": "Reported by the national CERT in November as infrastructure of an active intrusion set", "added_by": "threat feed"},
    {"indicator": "192.0.2.222", "category": "phishing host", "note": "Credential-harvesting pages imitating a bank login", "added_by": "threat feed"},
    {"indicator": "203.0.113.180", "category": "malware distribution", "note": "Hosts second-stage payloads", "added_by": "threat feed"},
)


def _sql_str(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def render_seed_sql() -> str:
    """The bounded INSERT that seeds `threat_intel`. Safe to run again: the table is upsert."""
    rows = ",\n".join("  (" + ", ".join(_sql_str(row[column]) for column in COLUMNS) + ")" for row in SEED)
    return (
        "-- Known bad addresses to start with. Rendered from cyberhouse/intel.py: edit SEED there,\n"
        "-- then run `uv run setup-tables --write-seed`. Running this again is harmless (upsert by indicator).\n"
        "INSERT INTO `threat_intel` VALUES\n" + rows + ";\n"
    )


def add(indicator: str, category: str, note: str = "", added_by: str = "analyst") -> dict:
    """Upsert one row into `threat_intel`, straight to the topic so it lands in under a second.

    The table is upsert, so Flink keeps `indicator` in the message key; both key and value are
    Avro with the schemas `setup-tables` registered.
    """
    from confluent_kafka import Producer
    from confluent_kafka.schema_registry import SchemaRegistryClient
    from confluent_kafka.schema_registry.avro import AvroSerializer
    from confluent_kafka.serialization import MessageField, SerializationContext

    settings = config.load(config.KAFKA_KEYS)
    registry = SchemaRegistryClient(
        {
            "url": settings["SCHEMA_REGISTRY_URL"],
            "basic.auth.user.info": f"{settings['SCHEMA_REGISTRY_API_KEY']}:{settings['SCHEMA_REGISTRY_API_SECRET']}",
        }
    )
    serialize = AvroSerializer(registry, schema_str=None, conf={"auto.register.schemas": False, "use.latest.version": True})
    row = {"indicator": indicator, "category": category, "note": note, "added_by": added_by}
    # Flink registers a single-column primary key either as a record wrapping the column or as a bare string.
    key_schema = json.loads(registry.get_latest_version(f"{TOPIC}-key").schema.schema_str)
    key = indicator if key_schema in ("string", {"type": "string"}) else {"indicator": indicator}
    producer = Producer(
        {
            "bootstrap.servers": settings["KAFKA_BOOTSTRAP"].split("://", 1)[-1],
            "security.protocol": "SASL_SSL",
            "sasl.mechanisms": "PLAIN",
            "sasl.username": settings["KAFKA_API_KEY"],
            "sasl.password": settings["KAFKA_API_SECRET"],
        }
    )
    errors: list[str] = []
    producer.produce(
        TOPIC,
        key=serialize(key, SerializationContext(TOPIC, MessageField.KEY)),
        value=serialize({k: v for k, v in row.items() if k != "indicator"}, SerializationContext(TOPIC, MessageField.VALUE)),
        on_delivery=lambda error, _message: errors.append(str(error)) if error else None,
    )
    producer.flush(10)
    if errors:
        raise RuntimeError(errors[0])
    return row


def main() -> None:
    parser = argparse.ArgumentParser(description="List or add known bad addresses in the threat_intel table")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="Print the rows, read from the Lightning Table")
    adding = commands.add_parser("add", help="Add or replace one address")
    adding.add_argument("indicator", help="IP address")
    adding.add_argument("--category", default="known bad address", help='What it is, e.g. "exfiltration drop site"')
    adding.add_argument("--note", default="", help="Where the information came from")
    args = parser.parse_args()

    if args.command == "add":
        try:
            row = add(args.indicator, args.category, args.note)
        except Exception as error:  # noqa: BLE001 - one message for the person at the terminal
            sys.exit(f"Could not add it: {error}\n  Has `uv run setup-tables` created the threat_intel table?")
        print(f"ok {row['indicator']} is now in threat intel as: {row['category']}")
        return

    from cyberhouse.lightning import LightningClient, LightningError

    try:
        rows = LightningClient.from_env().query(f"SELECT * FROM `{TOPIC}`")
    except LightningError as error:
        sys.exit(f"Could not read threat_intel: {error}")
    for row in sorted(rows, key=lambda r: r["indicator"]):
        print(f"{row['indicator']:<18} {row['category']:<28} {row.get('note') or ''}")


if __name__ == "__main__":
    main()
