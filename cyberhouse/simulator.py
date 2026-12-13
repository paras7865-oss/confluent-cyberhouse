"""``log-sim`` — the sample-data producer: stream security logs into the three raw topics.

Plays one morning at the office (08:00-11:45 by default). One real second is one minute at the
office, so the morning takes 3 minutes 45 seconds. Every tick produces ordinary background traffic for
every host and user, plus whatever each entity's script says happens at that minute:

  raw_paloalto   Palo Alto style traffic and threat logs   (hosts behind pa-fw-01)
  raw_cisco      Cisco ASA style connection logs            (hosts behind asa-fw-02)
  raw_identity   identity-provider and cloud audit events   (users and service accounts)

`event_time` is the real wall clock (what Flink windows and watermarks on); `office_clock` is the
time at the office (what the agent compares with scheduled jobs and working hours).

  uv run log-sim                          # one morning, live
  uv run log-sim --seconds-per-minute 2   # slower: a 7.5-minute morning
  uv run log-sim --dry-run --fast         # print the events, no Kafka, no waiting
  uv run log-sim --seed 7                 # different noise, same scenarios

Run `uv run setup-tables` first: the simulator serializes with the schemas Flink registered.
In production the same three topics are fed by log collectors (a Syslog or Splunk S2S connector
for the firewalls, managed source connectors for cloud and identity logs); nothing downstream changes.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
import time
from collections.abc import Iterator

from cyberhouse import config
from cyberhouse.entities import ENTITIES, Entity, Step, clock, minutes

PALOALTO, CISCO, IDENTITY = "raw_paloalto", "raw_cisco", "raw_identity"
TOPICS = (PALOALTO, CISCO, IDENTITY)
KEY_FIELD = {PALOALTO: "src", CISCO: "src_ip", IDENTITY: "user_id"}

# 60 quiet minutes before anything scripted happens at 09:05: the anomaly detector in pipeline/03
# says nothing for an entity's first 12 five-second windows.
DEFAULT_START = "08:00"
DEFAULT_END = "11:45"
WINDOW_SEC = 5  # pipeline/03 groups events into 5-second windows
START_ALIGN_SEC = 15  # pipeline/04 re-checks standing network conditions on 15-second boundaries
MB = 1_000_000

FILE_SERVER = "10.0.1.10"
SAAS_SITES = ("192.0.2.10", "192.0.2.20", "192.0.2.30")
APPS = {443: "ssl", 445: "ms-ds-smb", 3389: "ms-rdp", 22: "ssh", 5985: "winrm"}
OFFICE_IP = {"vikram.nair": "10.0.6.42", "meera.iyer": "10.0.6.17", "rohan.das": "10.0.6.58", "svc-deploy": "10.0.3.7"}


def _connection(entity: Entity, dst: str, port: int, allowed: bool, sent: int, when: str) -> tuple[str, dict]:
    """One firewall connection log, in the vendor format of the firewall this host sits behind."""
    if entity.log_source == "paloalto":
        return PALOALTO, {
            "device_name": "pa-fw-01",
            "log_type": "TRAFFIC",
            "src": entity.entity_id,
            "dst": dst,
            "dport": port,
            "app": APPS.get(port, "unknown-tcp"),
            "action": "allow" if allowed else "deny",
            "bytes_sent": sent if allowed else 0,
            "bytes_received": sent // 20 if allowed else 0,
            "threat_name": "",
            "office_clock": when,
        }
    return CISCO, {
        "hostname": "asa-fw-02",
        "message_id": "302014" if allowed else "106023",
        "src_ip": entity.entity_id,
        "dst_ip": dst,
        "dst_port": port,
        "protocol": "tcp",
        "acl_action": "permit" if allowed else "deny",
        "bytes": sent if allowed else 0,
        "office_clock": when,
    }


def _identity(entity: Entity, event_type: str, when: str, *, source_ip: str, country: str, device: str = "",
              resource: str = "", size: int = 0) -> tuple[str, dict]:
    return IDENTITY, {
        "user_id": entity.entity_id,
        "event_type": event_type,
        "source_ip": source_ip,
        "country": country,
        "device_id": device,
        "resource": resource,
        "bytes": size,
        "office_clock": when,
    }


def _host_background(entity: Entity, when: str, rng: random.Random) -> list[tuple[str, dict]]:
    """Ordinary traffic: the file server, and one or two SaaS sites, a few MB each."""
    events = [_connection(entity, FILE_SERVER, 445, True, rng.randint(1, 5) * MB, when)]
    for _ in range(rng.randint(1, 2)):
        events.append(_connection(entity, rng.choice(SAAS_SITES), 443, True, rng.randint(2, 20) * MB, when))
    return events


def _host_step(entity: Entity, step: Step, when: str, rng: random.Random) -> list[tuple[str, dict]]:
    if step.kind == "SCAN":
        events = []
        for _ in range(step.per_minute):
            dst = f"10.0.{rng.randint(5, 7)}.{rng.randint(1, 254)}"
            port = rng.choice(step.ports) if step.ports else rng.randint(1, 1024)
            events.append(_connection(entity, dst, port, rng.random() >= 0.7, 10_000, when))
        return events
    if step.kind == "TRANSFER":
        return [_connection(entity, step.dst, 443, True, int(step.mb * MB * rng.uniform(0.95, 1.05)), when)]
    if step.kind == "THREAT":
        if entity.log_source != "paloalto":
            raise ValueError(f"{entity.entity_id}: only the Palo Alto feed carries THREAT logs")
        _, event = _connection(entity, step.dst, 443, True, 0, when)
        return [(PALOALTO, {**event, "log_type": "THREAT", "action": "alert", "threat_name": step.threat})]
    raise ValueError(f"{entity.entity_id}: {step.kind} is not a host step")


def _user_background(entity: Entity, minute: int, when: str, rng: random.Random) -> list[tuple[str, dict]]:
    """An ordinary login in the morning, then the odd small download from the office."""
    home = dict(source_ip=OFFICE_IP.get(entity.entity_id, "10.0.6.99"), country=entity.usual_countries.split(",")[0],
                device=entity.known_devices.split(",")[0])
    events = []
    if entity.morning_login and minute == minutes(entity.morning_login):
        events.append(_identity(entity, "LOGIN_SUCCESS", when, **home))
    signed_in = entity.entity_type == "service_account" or (
        entity.morning_login is not None and minute > minutes(entity.morning_login)
    )
    if signed_in and rng.random() < 0.2:
        resource = "s3://build-artifacts" if entity.entity_type == "service_account" else "s3://team-documents"
        events.append(_identity(entity, "DATA_DOWNLOAD", when, resource=resource, size=rng.randint(2, 30) * MB, **home))
    return events


def _user_step(entity: Entity, step: Step, when: str) -> list[tuple[str, dict]]:
    return [
        _identity(entity, step.kind, when, source_ip=step.source_ip, country=step.country, device=step.device,
                  resource=step.resource, size=step.mb * MB)
        for _ in range(step.per_minute)
    ]


def workday(start: str = DEFAULT_START, end: str = DEFAULT_END, seed: int = 42) -> Iterator[tuple[int, list[tuple[str, dict]]]]:
    """Yield (minute of day, [(topic, event), ...]) for every minute from start to end inclusive.

    Deterministic for a seed. Events carry no `event_time`: the caller stamps it when it sends them.
    """
    rng = random.Random(seed)
    for minute in range(minutes(start), minutes(end) + 1):
        when = clock(minute)
        events: list[tuple[str, dict]] = []
        for entity in ENTITIES:
            if entity.is_host:
                events += _host_background(entity, when, rng)
                for step in entity.script:
                    if step.active(minute):
                        events += _host_step(entity, step, when, rng)
            else:
                events += _user_background(entity, minute, when, rng)
                for step in entity.script:
                    if step.active(minute):
                        events += _user_step(entity, step, when)
        yield minute, events


class KafkaSink:
    """Avro producer for the three raw topics, using the schemas `setup-tables` registered."""

    def __init__(self) -> None:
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
        for topic in TOPICS:
            try:
                registry.get_latest_version(f"{topic}-value")
            except Exception as error:
                sys.exit(f"No schema for {topic} yet ({error}).\n  Run `uv run setup-tables` first.")

        self._serialize = AvroSerializer(
            registry, schema_str=None, conf={"auto.register.schemas": False, "use.latest.version": True}
        )
        self._contexts = {topic: SerializationContext(topic, MessageField.VALUE) for topic in TOPICS}
        self._producer = Producer(
            {
                "bootstrap.servers": settings["KAFKA_BOOTSTRAP"].split("://", 1)[-1],
                "security.protocol": "SASL_SSL",
                "sasl.mechanisms": "PLAIN",
                "sasl.username": settings["KAFKA_API_KEY"],
                "sasl.password": settings["KAFKA_API_SECRET"],
                "linger.ms": 50,
            }
        )
        self.failed = 0
        self._first_error = ""

    def _delivered(self, error, _message) -> None:
        if error is not None:
            self.failed += 1
            if not self._first_error:
                self._first_error = str(error)
                print(f"  Kafka delivery failed: {error}", file=sys.stderr)

    def send(self, events: list[tuple[str, dict]]) -> None:
        for topic, event in events:
            self._producer.produce(
                topic,
                key=event[KEY_FIELD[topic]].encode("utf-8"),
                value=self._serialize(event, self._contexts[topic]),
                on_delivery=self._delivered,
            )
        self._producer.poll(0)

    def close(self) -> None:
        self._producer.flush(10)


class PrintSink:
    """--dry-run: one JSON line per event on stdout, with its topic."""

    failed = 0

    def send(self, events: list[tuple[str, dict]]) -> None:
        for topic, event in events:
            print(json.dumps({"topic": topic, **event}))

    def close(self) -> None:
        pass


def play(sink, start: str, end: str, seed: int, seconds_per_minute: float, quiet: bool) -> int:
    """Send one morning, paced against absolute deadlines so it never drifts. Returns events sent."""
    # Start on a 15-second wall-clock boundary so scripted steps line up with Flink's windows.
    began = time.time() if seconds_per_minute == 0 else math.ceil(time.time() / START_ALIGN_SEC) * START_ALIGN_SEC
    sent = 0
    for tick, (minute, events) in enumerate(workday(start, end, seed)):
        wait = began + tick * seconds_per_minute - time.time()
        if wait > 0:
            time.sleep(wait)
        now_ms = int(time.time() * 1000)
        for _, event in events:
            event["event_time"] = now_ms
        sink.send(events)
        sent += len(events)
        if not quiet:
            counts = {topic: sum(1 for t, _ in events if t == topic) for topic in TOPICS}
            print(f"{clock(minute)}  " + "  ".join(f"{topic} {count:3d}" for topic, count in counts.items()), file=sys.stderr)
    return sent


def main() -> None:
    parser = argparse.ArgumentParser(description="Stream sample security logs into raw_paloalto, raw_cisco and raw_identity")
    parser.add_argument("--start", default=DEFAULT_START, help=f"Time at the office when the run starts (default {DEFAULT_START})")
    parser.add_argument("--end", default=DEFAULT_END, help=f"Time at the office when the run ends (default {DEFAULT_END})")
    parser.add_argument(
        "--seconds-per-minute",
        type=float,
        default=1.0,
        metavar="N",
        help="Real seconds per minute at the office (default 1: a 3 minute 45 second morning)",
    )
    parser.add_argument("--seed", type=int, default=42, help="Seed for the background noise (default 42)")
    parser.add_argument("--dry-run", action="store_true", help="Print events as JSON lines instead of producing")
    parser.add_argument("--fast", action="store_true", help="Do not wait between ticks")
    parser.add_argument("--quiet", action="store_true", help="Do not print the per-minute count line")
    args = parser.parse_args()

    if minutes(args.end) < minutes(args.start):
        parser.error("--end must not be before --start")
    if args.seconds_per_minute <= 0:
        parser.error("--seconds-per-minute must be above 0")

    sink = PrintSink() if args.dry_run else KafkaSink()
    pace = 0.0 if args.fast else args.seconds_per_minute
    sent = 0
    try:
        sent = play(sink, args.start, args.end, args.seed, pace, args.quiet or args.dry_run)
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
    finally:
        sink.close()

    print(f"Sent {sent - sink.failed} events ({sink.failed} failed).", file=sys.stderr)
    if sink.failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
