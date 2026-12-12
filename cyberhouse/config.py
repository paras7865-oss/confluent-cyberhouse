"""Settings for `setup-tables` and `log-sim`, read from `.env` in the project root.

`uv run deploy` writes that file. `.env.example` is for filling it in by hand instead.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
SQL_DIR = ROOT / "sql"

FLINK_KEYS = (
    "CONFLUENT_ORGANIZATION_ID",
    "CONFLUENT_ENVIRONMENT_ID",
    "CONFLUENT_ENVIRONMENT_NAME",
    "CONFLUENT_CLUSTER_NAME",
    "CONFLUENT_REGION",
    "FLINK_COMPUTE_POOL_ID",
    "FLINK_API_KEY",
    "FLINK_API_SECRET",
)
KAFKA_KEYS = (
    "KAFKA_BOOTSTRAP",
    "KAFKA_API_KEY",
    "KAFKA_API_SECRET",
    "SCHEMA_REGISTRY_URL",
    "SCHEMA_REGISTRY_API_KEY",
    "SCHEMA_REGISTRY_API_SECRET",
)


def load(keys: tuple[str, ...]) -> dict[str, str]:
    """Return the named settings, or exit naming every one that is missing."""
    load_dotenv(ROOT / ".env", override=True)  # the file wins over stale shell exports
    values = {key: (os.environ.get(key) or "").strip() for key in keys}
    missing = [key for key, value in values.items() if not value]
    if missing:
        sys.exit("Missing in .env: " + ", ".join(missing) + "\n  Run `uv run deploy`, or copy .env.example to .env and fill it in for a cluster you already have.")
    return values


def flink_rest_endpoint(settings: dict[str, str]) -> str:
    """FLINK_REST_ENDPOINT if set, else the regional endpoint for an AWS compute pool."""
    load_dotenv(ROOT / ".env", override=True)  # the file wins over stale shell exports
    explicit = (os.environ.get("FLINK_REST_ENDPOINT") or "").strip()
    return (explicit or f"https://flink.{settings['CONFLUENT_REGION']}.aws.confluent.cloud").rstrip("/")
