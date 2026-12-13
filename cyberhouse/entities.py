"""The 80 simulated entities: their profile, and what each one does this morning.

Nine are scripted: seven scenarios and two that the scenarios need for contrast. The other 71 are
ordinary staff and machines doing ordinary things, generated below. They are the point of the
demo as much as the attacks are: an organisation is mostly quiet, and the agent has to leave it alone.

Single source of truth for both sides of the demo: `sql/05-seed-entity-profile.sql` is rendered
from the profiles here (`render_seed_sql`, kept identical by tests/test_scenarios.py), and the
simulator plays each entity's `script`. The scenario lives in the gap between the two: what an
entity is expected to do (the profile) against what it does today (the logs).

An entity is whatever the logs are about: a user or service account in the identity logs, or a
host (by IP address) in the firewall logs.
"""

from __future__ import annotations

from dataclasses import dataclass

IGNORE, WATCH, ESCALATE, CONTAIN = "IGNORE", "WATCH", "ESCALATE_SOC", "RECOMMEND_CONTAIN"
DECISIONS = (IGNORE, WATCH, ESCALATE, CONTAIN)


def minutes(clock: str) -> int:
    """'09:45' -> 585 minutes after midnight."""
    hours, mins = clock.split(":")
    return int(hours) * 60 + int(mins)


def clock(minute: int) -> str:
    """585 -> '09:45'."""
    return f"{(minute // 60) % 24:02d}:{minute % 60:02d}"


@dataclass(frozen=True)
class Step:
    """One scripted behaviour, from `start` up to (not including) `end`.

    `kind` is an identity event type (LOGIN_FAILURE, LOGIN_SUCCESS, MFA_DENIED, MFA_APPROVED,
    API_KEY_CREATED, ROLE_GRANTED, AUDIT_LOGGING_DISABLED, DATA_DOWNLOAD) for users and service
    accounts, or SCAN, TRANSFER or THREAT for hosts.
    """

    kind: str
    start: str
    end: str
    per_minute: int = 1
    country: str = ""
    device: str = ""
    source_ip: str = ""
    resource: str = ""
    mb: int = 0  # megabytes per event (DATA_DOWNLOAD, TRANSFER)
    dst: str = ""  # destination IP (TRANSFER, THREAT)
    ports: tuple[int, ...] = ()  # SCAN: ports tried; empty means any port from 1 to 1024
    threat: str = ""  # THREAT: the signature name the firewall reports

    def active(self, minute: int) -> bool:
        return minutes(self.start) <= minute < minutes(self.end)


@dataclass(frozen=True)
class Explains:
    """What the profile's expected behaviour accounts for. The mock agent reads this; the real
    agent reads the same thing as free text in `expected_behaviour`."""

    signals: tuple[str, ...]
    start: str = "00:00"
    end: str = "23:59"
    countries: tuple[str, ...] = ()  # for NEW_COUNTRY
    destinations: tuple[str, ...] = ()  # for HIGH_OUTBOUND and OUTBOUND_SPIKE


@dataclass(frozen=True)
class Entity:
    entity_id: str  # user name, service account name, or host IP address
    entity_type: str  # user | service_account | host
    display_name: str
    department: str
    criticality: str  # low | medium | high
    privileged: bool
    usual_countries: str  # comma-separated ISO codes; empty for hosts
    known_devices: str  # comma-separated device IDs; empty for hosts
    expected_behaviour: str
    log_source: str  # identity | paloalto | cisco
    scenario: str
    expected_decisions: tuple[str, ...]  # distinct decisions in the order they first appear; () = no signals
    script: tuple[Step, ...] = ()
    explains: Explains | None = None
    morning_login: str | None = None  # users: an ordinary login from the usual country and device

    @property
    def is_host(self) -> bool:
        return self.entity_type == "host"


SMB_RDP_PORTS = (445, 3389, 22, 5985)
BACKUP_PROVIDER = "203.0.113.50"
EXFIL_DESTINATION = "198.51.100.77"  # already in the threat-intel seed
LEAK_DESTINATION = "198.51.100.200"  # not in threat intel until someone adds it during the demo

SCRIPTED: tuple[Entity, ...] = (
    Entity(
        entity_id="asha.rao",
        entity_type="user",
        display_name="Asha Rao",
        department="Sales",
        criticality="medium",
        privileged=False,
        usual_countries="IN",
        known_devices="LT-ASHA-01",
        expected_behaviour="Approved business travel to Singapore (SG) from 10 to 14 December; works from her own laptop",
        log_source="identity",
        scenario="Logs in from Singapore on her own laptop while on approved travel",
        expected_decisions=(IGNORE,),
        script=(Step("LOGIN_SUCCESS", "09:20", "09:21", country="SG", device="LT-ASHA-01", source_ip="203.0.113.9"),),
        explains=Explains(("NEW_COUNTRY",), countries=("SG",)),
    ),
    Entity(
        entity_id="vikram.nair",
        entity_type="user",
        display_name="Vikram Nair",
        department="Engineering",
        criticality="medium",
        privileged=False,
        usual_countries="IN",
        known_devices="LT-VIKRAM-02",
        expected_behaviour="Office hours 09:00-18:00 IST; no travel planned",
        log_source="identity",
        scenario="Three wrong passwords, then a login from his usual laptop in India",
        expected_decisions=(IGNORE,),
        script=(
            Step("LOGIN_FAILURE", "09:05", "09:08", country="IN", device="LT-VIKRAM-02", source_ip="10.0.6.42"),
            Step("LOGIN_SUCCESS", "09:08", "09:09", country="IN", device="LT-VIKRAM-02", source_ip="10.0.6.42"),
        ),
    ),
    Entity(
        entity_id="meera.iyer",
        entity_type="user",
        display_name="Meera Iyer",
        department="Finance",
        criticality="high",
        privileged=False,
        usual_countries="IN",
        known_devices="LT-MEERA-01",
        expected_behaviour="Office hours 09:00-18:00 IST; no travel planned; reads finance reports, a few MB at a time",
        log_source="identity",
        scenario="Account takeover: failed logins from Romania, an MFA prompt burst, a login on an unknown device, "
        "a new API key, then a bulk download of finance reports",
        expected_decisions=(WATCH, ESCALATE, CONTAIN),
        script=(
            Step("LOGIN_FAILURE", "10:00", "10:10", per_minute=2, country="RO", source_ip="192.0.2.44"),
            Step("MFA_DENIED", "10:10", "10:14", country="RO", source_ip="192.0.2.44"),
            Step("MFA_APPROVED", "10:15", "10:16", country="RO", source_ip="192.0.2.44"),
            Step("LOGIN_SUCCESS", "10:16", "10:17", country="RO", device="UNKNOWN-7F3A", source_ip="192.0.2.44"),
            Step("API_KEY_CREATED", "10:22", "10:23", country="RO", device="UNKNOWN-7F3A", source_ip="192.0.2.44",
                 resource="iam/api-keys"),
            Step("DATA_DOWNLOAD", "10:35", "10:45", country="RO", device="UNKNOWN-7F3A", source_ip="192.0.2.44",
                 resource="s3://finance-reports", mb=300),
        ),
        morning_login="08:12",
    ),
    Entity(
        entity_id="rohan.das",
        entity_type="user",
        display_name="Rohan Das",
        department="HR",
        criticality="medium",
        privileged=False,
        usual_countries="IN",
        known_devices="LT-ROHAN-03",
        expected_behaviour="Office hours 09:00-18:00 IST; no travel planned",
        log_source="identity",
        scenario="Quiet control user: one ordinary login",
        expected_decisions=(),
        morning_login="08:20",
    ),
    Entity(
        entity_id="svc-deploy",
        entity_type="service_account",
        display_name="CI/CD deploy account",
        department="Platform",
        criticality="high",
        privileged=True,
        usual_countries="IN",
        known_devices="ci-runner-01",
        expected_behaviour="Deploys applications from ci-runner-01; never changes audit, logging or IAM settings",
        log_source="identity",
        scenario="A privileged service account switches audit logging off",
        expected_decisions=(ESCALATE,),
        script=(
            Step("AUDIT_LOGGING_DISABLED", "09:55", "09:56", country="IN", device="ci-runner-01", source_ip="10.0.3.7",
                 resource="cloudtrail/org-trail"),
        ),
    ),
    Entity(
        entity_id="10.0.5.23",
        entity_type="host",
        display_name="fin-ws-023",
        department="Finance",
        criticality="high",
        privileged=False,
        usual_countries="",
        known_devices="",
        expected_behaviour="Finance workstation; talks to the file server 10.0.1.10 and to SaaS sites over 443, a few MB at a time",
        log_source="paloalto",
        scenario="Lateral movement, then exfiltration: tries SMB and RDP on dozens of internal hosts, "
        "then sends gigabytes to an unknown external address and trips a threat signature",
        expected_decisions=(ESCALATE, CONTAIN),
        script=(
            Step("SCAN", "10:30", "10:45", per_minute=8, ports=SMB_RDP_PORTS),
            Step("TRANSFER", "10:50", "11:10", mb=800, dst=EXFIL_DESTINATION),
            Step("THREAT", "10:52", "10:53", dst=EXFIL_DESTINATION, threat="Command-and-control beacon"),
        ),
    ),
    Entity(
        entity_id="10.0.5.31",
        entity_type="host",
        display_name="hr-ws-011",
        department="HR",
        criticality="medium",
        privileged=False,
        usual_countries="",
        known_devices="",
        expected_behaviour="HR workstation; talks to the file server 10.0.1.10 and to SaaS sites over 443, a few MB at a time",
        log_source="paloalto",
        scenario="A slow leak: half a gigabyte a minute to an address nobody has flagged. Add the address to "
        "threat intel during the demo and the agent's next decision changes",
        expected_decisions=(WATCH,),  # (WATCH, RECOMMEND_CONTAIN) once the destination is in threat intel
        script=(Step("TRANSFER", "10:55", "11:40", mb=450, dst=LEAK_DESTINATION),),
    ),
    Entity(
        entity_id="10.0.9.10",
        entity_type="host",
        display_name="backup-srv-01",
        department="Platform",
        criticality="high",
        privileged=False,
        usual_countries="",
        known_devices="",
        expected_behaviour=f"Backup server; offsite backup to {BACKUP_PROVIDER} every day between 09:00 and 10:00, "
        "about 1 GB per minute",
        log_source="cisco",
        scenario=f"The daily offsite backup: 1 GB per minute to {BACKUP_PROVIDER}, inside its usual hour",
        expected_decisions=(IGNORE,),
        script=(Step("TRANSFER", "09:15", "09:45", mb=1000, dst=BACKUP_PROVIDER),),
        explains=Explains(("HIGH_OUTBOUND", "OUTBOUND_SPIKE"), "09:00", "10:00", destinations=(BACKUP_PROVIDER,)),
    ),
    Entity(
        entity_id="10.0.2.5",
        entity_type="host",
        display_name="sec-scanner-01",
        department="Security",
        criticality="medium",
        privileged=False,
        usual_countries="",
        known_devices="",
        expected_behaviour="Authorised vulnerability scanner; scans every port on 10.0.0.0/16 every day between 09:30 and 10:30",
        log_source="cisco",
        scenario="The authorised vulnerability scan: hundreds of ports on internal hosts, inside its usual hour",
        expected_decisions=(IGNORE,),
        script=(Step("SCAN", "09:45", "10:15", per_minute=8),),
        explains=Explains(("PORT_SCAN", "LATERAL_FANOUT"), "09:30", "10:30"),
    ),
)

# ---- everyone else: ordinary staff and machines ------------------------------------

DEPARTMENTS = ("Engineering", "Sales", "Finance", "HR", "Operations", "Legal", "Platform", "Security")
CRITICALITY = {"Finance": "high", "Platform": "high", "Security": "high", "Legal": "medium"}
FIRST_NAMES = ("Aarav", "Diya", "Kabir", "Ananya", "Ishaan", "Saanvi", "Arjun", "Kavya", "Rahul", "Neha", "Siddharth", "Pooja",
               "Aditya", "Riya", "Karthik", "Sneha", "Manish", "Divya", "Nikhil", "Shreya", "Varun", "Tanvi", "Gaurav", "Lakshmi")
LAST_NAMES = ("Sharma", "Patel", "Reddy", "Menon", "Gupta", "Kapoor", "Joshi", "Pillai", "Bose", "Chopra", "Verma", "Kulkarni")
BACKGROUND_USERS = 44
BACKGROUND_HOSTS = 27
HOST_KINDS = (("ws", "workstation"), ("ws", "workstation"), ("srv", "application server"))


def _background() -> tuple[Entity, ...]:
    """71 quiet entities, the same every time: 44 users and 27 hosts spread over eight departments."""
    quiet: list[Entity] = []
    for index in range(BACKGROUND_USERS):
        first, last = FIRST_NAMES[index % len(FIRST_NAMES)], LAST_NAMES[(index * 5 + index // len(FIRST_NAMES)) % len(LAST_NAMES)]
        department = DEPARTMENTS[index % len(DEPARTMENTS)]
        quiet.append(
            Entity(
                entity_id=f"{first}.{last}".lower(),
                entity_type="user",
                display_name=f"{first} {last}",
                department=department,
                criticality=CRITICALITY.get(department, "medium"),
                privileged=department in ("Platform", "Security") and index % 3 == 0,
                usual_countries="IN",
                known_devices=f"LT-{first.upper()}-{10 + index:02d}",
                expected_behaviour="Office hours 09:00-18:00 IST; no travel planned",
                log_source="identity",
                scenario="Ordinary work",
                expected_decisions=(),
                morning_login=clock(minutes("08:03") + (index * 7) % 52),
            )
        )
    for index in range(BACKGROUND_HOSTS):
        department = DEPARTMENTS[(index * 3) % len(DEPARTMENTS)]
        short, kind = HOST_KINDS[index % len(HOST_KINDS)]
        quiet.append(
            Entity(
                entity_id=f"10.0.{20 + index % 8}.{11 + index}",
                entity_type="host",
                display_name=f"{department[:3].lower()}-{short}-{101 + index}",
                department=department,
                criticality=CRITICALITY.get(department, "medium") if short == "ws" else "high",
                privileged=False,
                usual_countries="",
                known_devices="",
                expected_behaviour=f"{department} {kind}; talks to the file server 10.0.1.10 and to SaaS sites over 443, a few MB at a time",
                log_source="paloalto" if index % 2 == 0 else "cisco",
                scenario="Ordinary traffic",
                expected_decisions=(),
            )
        )
    return tuple(quiet)


BACKGROUND = _background()
ENTITIES: tuple[Entity, ...] = SCRIPTED + BACKGROUND
BY_ID = {entity.entity_id: entity for entity in ENTITIES}
assert len(BY_ID) == len(ENTITIES), "entity ids must be unique"


def _sql_str(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def render_seed_sql() -> str:
    """The bounded INSERT that seeds `entity_profile`. Safe to run again: the table is upsert."""
    rows = ",\n".join(
        f"  ({_sql_str(e.entity_id)}, {_sql_str(e.entity_type)}, {_sql_str(e.display_name)}, {_sql_str(e.department)}, "
        f"{_sql_str(e.criticality)}, {'TRUE' if e.privileged else 'FALSE'}, {_sql_str(e.usual_countries)}, "
        f"{_sql_str(e.known_devices)}, {_sql_str(e.expected_behaviour)})"
        for e in ENTITIES
    )
    return (
        "-- The 80 entity profiles. Rendered from cyberhouse/entities.py: edit the profiles there,\n"
        "-- then run `uv run setup-tables --write-seed`. Running this again is harmless (upsert by entity_id).\n"
        "INSERT INTO `entity_profile` VALUES\n" + rows + ";\n"
    )
