"""A small client for Lightning Table queries: the read path of the Streamhouse.

A Lightning Table serves a topic's current state for low-latency reads. The dashboard and
`uv run threat-intel list` read through this client, with the Global API key deploy wrote to .env.
The streaming agent reads the same tables through the Real-Time Context Engine (MCP).

Queries go to the Lightning Tables query API:

  POST https://sql.<region>.aws.confluent.cloud/query/v1
  {"catalog_name": <environment id>, "database_name": <cluster id>, "query": "SELECT ...", "options": {...}}

A Lightning Table has to be enabled on a topic first (Console -> Topics -> + Enable). Until it is,
the API answers 404 for that topic and `LightningError.not_enabled` is true.
"""

from __future__ import annotations

import re

import requests

from cyberhouse import config

LIGHTNING_KEYS = ("LIGHTNING_MCP_ENDPOINT", "LIGHTNING_API_KEY", "LIGHTNING_API_SECRET", "CONFLUENT_REGION", "CONFLUENT_ENVIRONMENT_ID")
INTEGER_TYPES = ("TINYINT", "SMALLINT", "INT", "INTEGER", "BIGINT")
FLOAT_TYPES = ("FLOAT", "DOUBLE", "DECIMAL", "REAL")


class LightningError(Exception):
    def __init__(self, message: str, status: int = 0) -> None:
        super().__init__(message)
        self.status = status

    @property
    def not_enabled(self) -> bool:
        return self.status == 404


def cluster_id(mcp_endpoint: str) -> str:
    """The lkc-... id at the end of the Real-Time Context Engine endpoint deploy wrote to .env."""
    match = re.search(r"/kafka-clusters/(lkc-[a-z0-9]+)", mcp_endpoint)
    if not match:
        raise LightningError(f"LIGHTNING_MCP_ENDPOINT has no cluster id in it: {mcp_endpoint}")
    return match.group(1)


def convert(value, sql_type: str):
    """The query API returns every value as a string; give numbers and booleans their type back."""
    if value is None or not isinstance(value, str):
        return value
    base = sql_type.upper().split("(")[0].split(" ")[0]
    try:
        if base in INTEGER_TYPES:
            return int(value)
        if base in FLOAT_TYPES:
            return float(value)
    except ValueError:
        return value
    if base == "BOOLEAN":
        return value.lower() == "true"
    return value


def rows_from(payload: dict) -> list[dict]:
    """The rows of a query API reply, as dicts keyed by column name."""
    result = payload.get("result") or {}
    columns = [(column["name"], str(column.get("type") or "")) for column in (result.get("schema") or {}).get("columns") or []]
    return [
        {name: convert(value, sql_type) for (name, sql_type), value in zip(columns, row, strict=False)}
        for row in result.get("data") or []
    ]


class LightningClient:
    def __init__(self, region: str, environment_id: str, lkc_id: str, api_key: str, api_secret: str) -> None:
        self.url = f"https://sql.{region}.aws.confluent.cloud/query/v1"
        self.environment_id = environment_id
        self.lkc_id = lkc_id
        self.session = requests.Session()
        self.session.auth = (api_key, api_secret)

    @classmethod
    def from_env(cls) -> "LightningClient":
        settings = config.load(LIGHTNING_KEYS)
        return cls(
            settings["CONFLUENT_REGION"],
            settings["CONFLUENT_ENVIRONMENT_ID"],
            cluster_id(settings["LIGHTNING_MCP_ENDPOINT"]),
            settings["LIGHTNING_API_KEY"],
            settings["LIGHTNING_API_SECRET"],
        )

    def query(self, sql: str, max_rows: int = 10000, timeout: float = 15) -> list[dict]:
        body = {
            "catalog_name": self.environment_id,
            "database_name": self.lkc_id,
            "query": sql,
            "options": {"max_result_rows": max_rows, "result_format": "JSON"},
            "client_info": {"app": "cyberhouse"},
        }
        try:
            response = self.session.post(self.url, json=body, timeout=timeout)
        except requests.RequestException as error:
            raise LightningError(f"could not reach {self.url}: {error}") from error
        if response.status_code == 200:
            return rows_from(response.json())
        if response.status_code == 202:
            raise LightningError("the result was too large to return at once; narrow the query", 202)
        detail = response.text[:300]
        try:
            first = (response.json().get("errors") or [{}])[0]
            detail = first.get("detail") or first.get("title") or detail
        except ValueError:
            pass
        hints = {
            401: "The Global API key was rejected. Run `uv run deploy` again.",
            403: "The Global API key may not read this topic, or the query API is not enabled for your organization.",
            404: "No Lightning Table on this topic yet. Enable it in the Console: Topics -> + Enable.",
            429: "Rate limit reached; the next poll will try again.",
        }
        hint = hints.get(response.status_code, "")
        raise LightningError(f"HTTP {response.status_code}: {detail}" + (f" {hint}" if hint else ""), response.status_code)
