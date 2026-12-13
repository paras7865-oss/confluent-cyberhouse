"""Kafka -> BoardState consumer for the dashboard.

The fallback feed (`uv run dashboard --source kafka`), for when Lightning Tables cannot be queried.
Reads eight topics with the Kafka and Schema Registry keys in `.env`:

  - `raw_paloalto`, `raw_cisco`, `raw_identity` from the latest offset: only counted, to show the
    three log feeds flowing. A live view, not a replay of every log.
  - `entity_profile`, `threat_intel`, `entity_features`, `entity_signals`, `security_actions` from the earliest offset, so a dashboard
    opened mid-demo still shows the profiles and what was already decided.

`entity_signals` and `security_actions` do not exist until `uv run pipeline` has run. Subscribing
to a missing topic is fine: the consumer picks it up on a later metadata refresh. Only that
UNKNOWN_TOPIC noise is kept quiet. Every other error is said once in the terminal and published
into BoardState, so the page and `/healthz` carry the cause of an empty board.

`entity_profile` and `threat_intel` are upsert tables, so Flink puts their primary key in the message
key, not the value. Those keys are decoded and merged back in; no other key is read.
"""

from __future__ import annotations

import logging
import uuid

from confluent_kafka import OFFSET_BEGINNING, OFFSET_END, Consumer, KafkaError
from confluent_kafka.schema_registry import SchemaRegistryClient
from confluent_kafka.schema_registry.avro import AvroDeserializer
from confluent_kafka.serialization import MessageField, SerializationContext

from cyberhouse import config
from cyberhouse.dashboard.state import SOURCES, BoardState

logger = logging.getLogger("dashboard.consumer")

PROFILES, INTEL, FEATURES, SIGNALS, ACTIONS = "entity_profile", "threat_intel", "entity_features", "entity_signals", "security_actions"
ALL_TOPICS = [*SOURCES, PROFILES, INTEL, FEATURES, SIGNALS, ACTIONS]
KEY_COLUMN = {PROFILES: "entity_id", INTEL: "indicator"}  # upsert tables: the primary key lives in the message key
LATEST_TOPICS = set(SOURCES)

REMEDIATION = "Run `uv run deploy` again to rewrite .env."

# Expected before `uv run pipeline` has built the pipeline topics.
BENIGN_ERROR_CODES = frozenset(
    {
        KafkaError.UNKNOWN_TOPIC_OR_PART,
        KafkaError._UNKNOWN_TOPIC,
        KafkaError._UNKNOWN_PARTITION,
        KafkaError._PARTITION_EOF,
    }
)

ERROR_HINTS = {
    KafkaError._AUTHENTICATION: f"Kafka rejected the API key. {REMEDIATION}",
    KafkaError.SASL_AUTHENTICATION_FAILED: f"Kafka rejected the API key. {REMEDIATION}",
    KafkaError.TOPIC_AUTHORIZATION_FAILED: "The API key is not authorized for this topic. Check it belongs to this cluster.",
    KafkaError.GROUP_AUTHORIZATION_FAILED: "The API key is not authorized to join a consumer group on this cluster.",
    KafkaError.CLUSTER_AUTHORIZATION_FAILED: "The API key is not authorized on this cluster. It may belong to a deployment that was destroyed.",
    KafkaError._RESOLVE: "Could not resolve the bootstrap host. Check KAFKA_BOOTSTRAP in .env.",
    KafkaError._TRANSPORT: "Lost the broker connection. Harmless if the board keeps updating; "
    "if it stays empty, check the network and that the cluster still exists.",
    KafkaError._ALL_BROKERS_DOWN: "No broker is reachable. The cluster may be deleted, or the network is blocked.",
}


class ConsumerErrorReporter:
    """Keep the expected errors quiet; say every other one once, and publish it to the page.

    Once, because this sits in a 0.5 s poll loop and librdkafka repeats an authentication failure on
    every reconnect. Keyed by error code, so each distinct cause is still said.
    """

    def __init__(self, state: BoardState | None = None) -> None:
        self.state = state
        self.warned: set[object] = set()

    def _publish(self, code: str, detail: str) -> None:
        if self.state is not None:
            self.state.record_error(code, detail)

    def kafka_error(self, err: KafkaError) -> bool:
        """Report a Kafka error. Returns True if it was kept quiet as expected."""
        code = err.code()
        if code in BENIGN_ERROR_CODES:
            logger.debug("kafka: %s", err)
            return True
        detail = err.str() or str(err)
        hint = ERROR_HINTS.get(code)
        self._publish(err.name(), f"{detail}\n{hint}" if hint else detail)
        if code not in self.warned:
            self.warned.add(code)
            logger.warning("Kafka %s: %s", err.name(), detail)
            if hint:
                logger.warning("  %s", hint)
        return False

    def deserialize_error(self, topic: str, exc: Exception, field: str = "value") -> None:
        key = (topic, field)
        detail = f"Could not decode a {topic} {field}: {exc}"
        self._publish("DESERIALIZATION_FAILED", f"{detail}\nCheck the Schema Registry keys in .env.")
        if key not in self.warned:
            self.warned.add(key)
            logger.warning("%s. Check the Schema Registry keys in .env.", detail)

    def clear(self) -> None:
        if self.state is not None:
            self.state.clear_error()


def _build_consumer(settings: dict[str, str], error_cb) -> Consumer:
    return Consumer(
        {
            "bootstrap.servers": settings["KAFKA_BOOTSTRAP"].split("://", 1)[-1],
            "security.protocol": "SASL_SSL",
            "sasl.mechanisms": "PLAIN",
            "sasl.username": settings["KAFKA_API_KEY"],
            "sasl.password": settings["KAFKA_API_SECRET"],
            # A fresh group every launch: this is a live tail and never commits.
            "group.id": f"cyberhouse-dashboard-{uuid.uuid4().hex[:8]}",
            "enable.auto.commit": False,
            "auto.offset.reset": "earliest",
            "isolation.level": "read_uncommitted",
            "log_level": 0,
            # Connection and authentication failures arrive only here, not as poll() errors.
            "error_cb": error_cb,
        }
    )


def _build_deserializer(settings: dict[str, str]) -> AvroDeserializer:
    registry = SchemaRegistryClient(
        {
            "url": settings["SCHEMA_REGISTRY_URL"],
            "basic.auth.user.info": f"{settings['SCHEMA_REGISTRY_API_KEY']}:{settings['SCHEMA_REGISTRY_API_SECRET']}",
        }
    )
    # schema_str=None: the writer schema comes from the id in each message, so one deserializer serves every topic.
    return AvroDeserializer(registry, schema_str=None)


def key_column(deserialize, topic: str, raw_key: bytes | None, reporter: ConsumerErrorReporter | None = None) -> str | None:
    """The primary-key value from an upsert table's message key.

    Flink registers a single-column primary key either as a record wrapping the column or as a bare
    string, so both shapes are accepted.
    """
    if raw_key is None:
        return None
    try:
        key = deserialize(raw_key, SerializationContext(topic, MessageField.KEY))
    except Exception as exc:  # a bad key must not stop the tail
        if reporter is not None:
            reporter.deserialize_error(topic, exc, field="key")
        return None
    if isinstance(key, dict):
        return key.get(KEY_COLUMN[topic])
    return key if isinstance(key, str) else None


def _on_assign(consumer: Consumer, partitions) -> None:
    for partition in partitions:
        partition.offset = OFFSET_END if partition.topic in LATEST_TOPICS else OFFSET_BEGINNING
    consumer.assign(partitions)


def run_consumer(state: BoardState, stop) -> None:
    """Poll Kafka until `stop` is set, routing each record into `state`."""
    reporter = ConsumerErrorReporter(state)
    try:
        settings = config.load(config.KAFKA_KEYS)
        consumer = _build_consumer(settings, reporter.kafka_error)
        deserialize = _build_deserializer(settings)
    except SystemExit as exc:
        # On a daemon thread a SystemExit vanishes silently, leaving an empty board and no reason.
        logger.error("%s", exc)
        state.record_error("SETTINGS_MISSING", str(exc))
        return
    except Exception as exc:
        logger.error("Could not start the feed: %s", exc)
        state.record_error("FEED_START_FAILED", f"Could not start the feed: {exc}")
        return

    consumer.subscribe(ALL_TOPICS, on_assign=_on_assign)
    logger.info("Consuming %s", ", ".join(ALL_TOPICS))
    routes = {
        **{source: (lambda record, source=source: state.count_event(source, record)) for source in SOURCES},
        PROFILES: state.update_profile,
        INTEL: state.update_intel,
        FEATURES: state.add_features,
        SIGNALS: state.add_signal,
        ACTIONS: state.add_action,
    }
    try:
        while not stop.is_set():
            message = consumer.poll(0.5)
            if message is None:
                continue
            if message.error():
                reporter.kafka_error(message.error())
                continue
            topic = message.topic()
            try:
                value = deserialize(message.value(), SerializationContext(topic, MessageField.VALUE))
            except Exception as exc:  # one bad record must not stop the tail
                reporter.deserialize_error(topic, exc)
                continue
            if value is None:
                continue
            column = KEY_COLUMN.get(topic)
            if column and column not in value:
                key = key_column(deserialize, topic, message.key(), reporter)
                if key is None:
                    continue
                value[column] = key
            routes[topic](value)
            reporter.clear()
    except Exception as exc:
        logger.error("The feed stopped: %s", exc)
        state.record_error("FEED_STOPPED", f"The feed stopped: {exc}")
    finally:
        consumer.close()
