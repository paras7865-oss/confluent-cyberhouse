# Cyberhouse

A real-time agent that reads security logs from firewalls and identity systems and decides what each
unusual event means: ordinary work, something to watch, or an attack in progress that should be
contained now.

Built on Confluent Cloud with **Flink SQL**, a **Streaming Agent** and **Lightning Tables**.

![Cyberhouse dashboard: a kill-chain board with one row per entity, the agent's decisions, and the windows Flink flagged](docs/images/dashboard.png)

> [!NOTE]
> **Status (12 Dec 2026).** The sample-data producer, the offline detection rules, the dashboard and
> the 54 tests run and pass locally. The Flink SQL in `sql/` and `pipeline/` has not yet been run
> against a Confluent Cloud cluster. It follows the statements that work in the Energy Guardian and
> Telemetry Intelligence repos, but three things are new here and are the first to check:
> the `INSERT ... UNION ALL` in `pipeline/02`, `COUNT(DISTINCT ...)` inside the window in
> `pipeline/03`, and the running totals (`SUM(...) OVER`) next to `ML_DETECT_ANOMALIES` in `pipeline/03`.

## The idea

Large organisations rarely miss an attack because no alert fired. They miss it because every step
looked legitimate on its own: a login with a valid password, a new API key, a file download. The
alerts sit in different tools and nobody joins them in time.

Cyberhouse joins them as they happen. Flink computes cheap signals per user and per host, keeps a
running history for each, and a streaming agent judges every signal against that history and against
what the organisation expects of that entity.

| Decision | When |
|---|---|
| `IGNORE` | The profile explains the signal: approved travel, the authorised scanner, the scheduled backup, a mistyped password |
| `WATCH` | A weak signal nothing explains, with no follow-on yet |
| `ESCALATE_SOC` | A serious event nothing explains, with no damage shown yet |
| `RECOMMEND_CONTAIN` | Evidence of compromise plus damage under way: a new API key or bulk download after a credential attack, or a large outbound transfer after a host probed the network |

The same signal gets different decisions for different entities. That is the point:

| Signal | Ignored for | Acted on for |
|---|---|---|
| Login from a new country | Asha Rao, on approved travel to Singapore | Meera Iyer, after 20 failed logins and 4 denied MFA prompts |
| Dozens of internal hosts contacted | `sec-scanner-01`, the authorised scanner, in its scan hour | `fin-ws-023`, a finance workstation |
| Gigabytes sent out | `backup-srv-01`, to the backup provider, in its backup hour | `fin-ws-023`, to an unknown address, after it probed the network |
| Failed logins | Vikram Nair: three, then a login from his own laptop | Meera Iyer: twenty from Romania, no login yet |

## How it works

```
log-sim ─┬─► raw_paloalto ─┐
         ├─► raw_cisco ────┼─► security_events ─► entity_features ─► entity_signals ─► cyber_sentinel ─► security_actions
         └─► raw_identity ─┘   one common          5 s windows,       windows worth      streaming agent    IGNORE / WATCH /
                               schema              counts, ML spike,  judging, joined    (AI_RUN_AGENT)     ESCALATE_SOC /
                                                   running totals     with the profile                      RECOMMEND_CONTAIN
                                                                           ▲
                                                             entity_profile (upsert, Lightning Table)
```

**Flink normalises and detects, the agent judges.**

1. **`security_events`**: Palo Alto, Cisco ASA and identity logs arrive with different field names
   and codes. One `INSERT` maps all three to a common schema. Nothing downstream knows the vendors.
2. **`entity_features`**: Flink groups each entity's events into 5-second windows and counts what
   matters: failed logins, denied MFA prompts, IAM changes, ports and internal hosts touched,
   megabytes sent out. `ML_DETECT_ANOMALIES` flags an outbound spike. Running totals carry each
   entity's history forward, so a later signal arrives with its past attached.
3. **`entity_signals`**: only the flagged windows go on, each joined to the entity's profile. Thirteen
   signal types, listed under [Data model](#data-model).
4. **`cyber_sentinel`**: a Streaming Agent on Claude hosted in Confluent reads each signal and decides.
   `security_actions` holds its decision, the attack stage, the reason and the next step for the analyst.
5. **Lightning Tables** on `entity_profile` and `security_actions` serve the current state to apps
   and, through the Real-Time Context Engine, to AI agents such as Claude Code.

Two design choices worth knowing:

- **The agent never sees raw log text.** It gets counts, flags and the profile. Threat names,
  resource paths and other strings an attacker can influence stay in the raw topics, which closes the
  obvious prompt-injection route.
- **The agent is advisory.** It recommends containment; it does not disable accounts or isolate hosts.

### From sample data to real logs

`log-sim` writes to the three raw topics directly. In production the same topics are fed by collectors,
and nothing downstream changes:

| Source | How it reaches Confluent Cloud |
|---|---|
| Palo Alto, Cisco and other network devices | They push syslog, so something must listen inside the network: a self-managed Kafka Connect worker with the **Syslog Source** connector (or **Splunk S2S Source** where Splunk forwarders already exist), or a log shipper with a Kafka output. There is no fully managed connector for this. |
| Cloud audit logs | Fully managed sources: **Amazon CloudWatch Logs**, **Amazon S3**, **Azure Event Hubs**, **Google Cloud Pub/Sub** |
| Identity providers and SaaS audit logs | Fully managed **HTTP Source** (API polling) or **Webhook Source** |
| Decisions out to the SIEM | Fully managed sinks: **Splunk**, **Azure Log Analytics** (Microsoft Sentinel), **OpenSearch**, **Elasticsearch**, **ServiceNow**, **HTTP** |

Adding a vendor means one new raw table and one more `SELECT` in `pipeline/02-normalise.sql`.

## What you need

- A **Confluent Cloud account** with a payment method. To create a new environment your user needs
  OrganizationAdmin; to deploy into an environment you already have, EnvironmentAdmin on it is enough.
- Your organization must be able to use **Confluent-hosted models** and **Streaming Agents** (Open Preview).
- **Git, uv, Terraform and the Confluent CLI**:

  <details>
  <summary>Install on Mac</summary>

  ```bash
  brew install git uv
  brew tap hashicorp/tap
  brew install hashicorp/tap/terraform
  brew install --cask confluent-cli
  ```

  </details>

  <details>
  <summary>Install on Windows (PowerShell)</summary>

  ```powershell
  winget install --id Git.Git -e --scope user --source winget
  winget install --id astral-sh.uv -e --source winget
  winget install --id Hashicorp.Terraform -e --source winget
  winget install --id ConfluentInc.Confluent-CLI -e --source winget
  ```

  Close PowerShell and open a new window afterwards.

  </details>

  Check that each prints a version: `git --version`, `uv --version`, `terraform -version`, `confluent version`.

You do not create or paste any API keys.

## Step-by-step guide

About 25 minutes, 10 of them waiting for deploy. Run every command from the repo folder.

### Step 1: Get the code

```bash
git clone https://github.com/paras7865-oss/confluent-cyberhouse.git
cd confluent-cyberhouse
```

### Step 2: Sign in to Confluent Cloud

```bash
confluent login
```

### Step 3: Deploy

Into a new environment:

```bash
uv run deploy
```

Or into an environment you already have:

```bash
uv run deploy --environment env-xxxxx
```

Answer `y` when it asks. Deploy takes about 10 minutes and:

1. creates one Cloud API key from your login,
2. runs Terraform (`terraform/core`): a Standard cluster on AWS (`us-east-1` by default), a Flink
   compute pool and the API keys, plus the environment and service accounts when it is a new environment,
3. writes the keys to `.env`,
4. creates the `raw_paloalto`, `raw_cisco`, `raw_identity` and `entity_profile` tables and seeds nine
   entity profiles.

**You should see** `Cyberhouse is deployed`, with the **catalog** and **database** names to use in
the Flink SQL workspace. Note them.

> [!WARNING]
> The deployment costs money while it exists (cluster, Stream Governance, Flink while statements
> run). Run `uv run destroy` when you are done.

<details>
<summary>What is different in an existing environment</summary>

- Deploy adds a new cluster and Flink pool to your environment, and you own the API keys.
- The environment must already have Schema Registry (Stream Governance) enabled.
- Flink statements run as you, and Confluent stops user-run statements after 4 hours. Run
  `uv run pipeline --reset` to restart them.
- `uv run destroy` keeps your environment and removes only the cluster, pool and keys.

</details>

### Step 4: Build the pipeline

```bash
uv run pipeline
```

It submits the seven files in [`pipeline/`](pipeline) in order and waits for each to start:

| File | Creates | What it does |
|---|---|---|
| `01-security-events-table.sql` | `security_events` | The common schema, with its own watermark |
| `02-normalise.sql` | a running `INSERT` | Maps Palo Alto, Cisco and identity logs to the common schema |
| `03-entity-features.sql` | `entity_features` | 5-second windows per entity, outbound spike from `ML_DETECT_ANOMALIES`, running totals |
| `04-entity-signals.sql` | `entity_signals` | Flagged windows joined to the entity profile |
| `05-model-cyber-llm.sql` | `cyber_llm` | Claude hosted in Confluent; no key |
| `06-agent-cyber-sentinel.sql` | `cyber_sentinel` | The streaming agent and its decision rules |
| `07-security-actions.sql` | `security_actions` | Runs the agent on each signal and splits the answer into columns |

**You should see** seven lines starting with `ok`, four of them `RUNNING`.

Build the pipeline **before** starting the logs. The normalising `INSERT` then reads the three topics
in step, and the anomaly detector sees the quiet first hour.

### Step 5: Open the dashboard

In a **second terminal**:

```bash
uv run dashboard
```

It opens http://localhost:8004. The three feed counters move when the logs start; the board and the
two panels fill in when the pipeline produces data. Leave it running. If the port is taken, add `--port 8009`.

### Step 6: Start the logs

In a **third terminal**:

```bash
uv run log-sim
```

One real second is one minute at the office: 08:00 to 11:30 in 3 minutes 30 seconds. The first 60
seconds are quiet on purpose, while the anomaly detector learns each host's normal traffic.

**You should see** on the dashboard, as the morning plays:

| Time at the office | Entity | What happens | Expected decision |
|---|---|---|---|
| 09:05 | Vikram Nair | Three wrong passwords, then a login from his own laptop | `IGNORE`, mistyped password |
| 09:15–09:45 | `backup-srv-01` (Cisco) | 1 GB a minute to the backup provider | `IGNORE`, scheduled backup |
| 09:20 | Asha Rao | Login from Singapore on her own laptop | `IGNORE`, approved travel |
| 09:45–10:15 | `sec-scanner-01` (Cisco) | Hundreds of ports on internal hosts | `IGNORE`, authorised scanner |
| 09:55 | `svc-deploy` | Audit logging switched off | `ESCALATE_SOC`, defense evasion |
| 10:00–10:10 | Meera Iyer | 20 failed logins from Romania | `WATCH`, credential access |
| 10:10–10:14 | Meera Iyer | Four denied MFA prompts | `ESCALATE_SOC`, credential access |
| 10:16 | Meera Iyer | Login from Romania on an unknown device | `ESCALATE_SOC`, initial access |
| 10:22 | Meera Iyer | New API key | `RECOMMEND_CONTAIN`, persistence |
| 10:30–10:45 | `fin-ws-023` (Palo Alto) | SMB and RDP attempts on dozens of internal hosts | `ESCALATE_SOC`, lateral movement |
| 10:35–10:45 | Meera Iyer | 3 GB of finance reports downloaded | `RECOMMEND_CONTAIN`, exfiltration |
| 10:50–11:10 | `fin-ws-023` (Palo Alto) | 800 MB a minute to an unknown address, plus a threat signature hit | `RECOMMEND_CONTAIN`, exfiltration |
| all morning | Rohan Das, `hr-ws-011` | Ordinary work | nothing to judge |

On the board, Meera Iyer's row and `fin-ws-023`'s row walk left to right across the attack stages.
The other rows stay in the first column.

### Step 7: Check the data in Flink SQL

In the Flink SQL workspace, with the catalog and database deploy printed:

```sql
SELECT entity_id, office_clock, signals, decision, attack_stage, reason, recommended_action
FROM `security_actions`
WHERE decision <> 'IGNORE';
```

To see the flow as a graph, open **Stream Lineage** for the cluster in the Console.

### Step 8: Enable Lightning Tables

In the Console, open [Topics](https://confluent.cloud/go/topics), select your environment and
cluster, and click **+ Enable** in the **Lightning Tables** column for:

- `entity_profile`
- `security_actions`
- optionally `entity_signals`, so an AI agent can explain how a decision came about

Each takes a couple of minutes. Wait for **Lightning Table is enabled**.

### Step 9: Ask Claude about the incidents

The Real-Time Context Engine is the MCP endpoint in front of your Lightning Tables. Connect Claude
Code to it and you can question the live data in plain language.

```bash
uv run setup-rtce --check    # tests the connection and lists the queryable topics
uv run setup-rtce            # registers the MCP server with Claude Code
claude                       # start Claude Code in this folder
```

In Claude Code, run `/mcp` and check that `cyberhouse-rtce` shows as connected. Then ask:

```text
Which entities did the Cyber Sentinel agent want contained this morning, and why?
```

```text
Write the incident timeline for meera.iyer from the live data, one line per attack stage.
```

```text
How many signals did the agent ignore, compared with how many it escalated?
```

### Step 10: Run it again, or tear it down

```bash
uv run pipeline --reset     # fresh pipeline; then run log-sim again
uv run destroy              # remove everything deploy created
```

Stop `log-sim` and the dashboard with Ctrl-C first. Reset the pipeline before every new run: the
running totals count from when the pipeline started, so a second morning on the same pipeline would
add to the first.

## Try it without a Confluent account

```bash
uv run dashboard --mock            # the dashboard on a built-in offline feed
uv run log-sim --dry-run --fast    # print the sample logs
uv run setup-tables --dry-run      # print the table SQL
uv run pipeline --dry-run          # print the pipeline SQL
uv run pytest                      # 54 checks, no network
```

The offline feed plays the same morning and applies the same thresholds in plain Python
(`cyberhouse/detection.py`), with a rule standing in for the agent.

## Commands

| Command | What it does |
|---|---|
| `uv run deploy` | Builds everything from your Confluent login. Safe to run again. `--environment env-xxxxx` uses an existing environment; `--region` picks another AWS region. |
| `uv run destroy` | Deletes what deploy created and the local `.env`. An existing environment is kept. |
| `uv run setup-tables` | Creates the four source tables and seeds the profiles. Deploy runs it; safe to run again. `--drop` drops them first. |
| `uv run pipeline` | Submits `pipeline/*.sql` in order. `--reset` rebuilds, `--drop` removes. |
| `uv run log-sim` | The sample-data producer: streams one morning. `--seconds-per-minute 2` slows it, `--seed 7` changes the noise. |
| `uv run dashboard` | Live dashboard at http://localhost:8004. `--mock` runs it offline, `--port` changes the port. |
| `uv run setup-rtce` | Connects Claude Code to your Lightning Tables. `--check` only tests, `--remove` unregisters. |
| `uv run pytest` | Checks the scenarios and that the SQL, the code and the dashboard agree. |

## Troubleshooting

- **Deploy fails partway.** Fix the cause it prints and run `uv run deploy` again; it picks up where it stopped.
- **`uv run pipeline` says a table already exists.** An earlier run built it. Use `uv run pipeline --reset`.
- **`entity_features` stays empty.** Check `SELECT * FROM security_events` returns rows from all three
  `log_source` values. If it is empty, the normalising `INSERT` (statement `cyberhouse-pipeline-02-normalise`)
  is not running.
- **No outbound spike at 09:15.** The detector needs a quiet minute first. Run `uv run pipeline --reset`,
  then start `uv run log-sim` from its default 08:00. `HIGH_OUTBOUND` is a plain threshold and still fires.
- **Windows are missing events.** The logs were started before the pipeline, so the `INSERT` read a
  backlog out of order. Run `uv run pipeline --reset`, then `uv run log-sim`.
- **`entity_signals` is empty but `entity_features` has flagged rows.** Check
  `SELECT * FROM entity_profile` returns nine rows; if not, run `uv run setup-tables`.
- **`decision` is NULL in `security_actions`.** Look at `raw_response` and `agent_status` in the same
  row. An empty response usually means Confluent-hosted models or Streaming Agents are not enabled
  for your organization.
- **The dashboard stays empty.** The reason is printed in its terminal and served at
  http://localhost:8004/healthz.
- **Statements stopped after a few hours.** In an existing environment they run as you and stop
  after 4 hours. Run `uv run pipeline --reset`.

## Data model

Three raw topics (append, Avro), each in its vendor's shape:

| Topic | Key columns |
|---|---|
| `raw_paloalto` | `log_type` (TRAFFIC, THREAT), `src`, `dst`, `dport`, `action` (allow, deny, alert), `bytes_sent`, `threat_name` |
| `raw_cisco` | `message_id` (302014 permitted, 106023 denied), `src_ip`, `dst_ip`, `dst_port`, `acl_action`, `bytes` |
| `raw_identity` | `user_id`, `event_type`, `source_ip`, `country`, `device_id`, `resource`, `bytes` |

Every raw event also carries `event_time` (real wall-clock time, 5-second watermark; Flink windows on
this) and `office_clock` (simulated time at the office, `HH:mm`; the agent compares it with scheduled
jobs). With real logs, `office_clock` would be derived from `event_time` in the site's time zone.

`security_events` (append): the common schema. `entity_id` is the source IP for firewall logs and
the user for identity logs. `event_class` is `CONN_ALLOW`, `CONN_DENY`, `THREAT` or the identity event type.

`entity_profile` (upsert by `entity_id`): `entity_type`, `display_name`, `department`, `criticality`,
`privileged`, `usual_countries`, `known_devices`, and `expected_behaviour` in plain words, for
example `Authorised vulnerability scanner; scans every port on 10.0.0.0/16 every day between 09:30 and 10:30`.

The thirteen signals, per 5-second window (five minutes at the office):

| Signal | Raised when |
|---|---|
| `FAILED_LOGINS` | 3 or more failed logins |
| `MFA_FATIGUE` | 3 or more denied MFA prompts |
| `NEW_COUNTRY`, `NEW_DEVICE` | A login succeeds from a country or device not in the profile |
| `API_KEY_CREATED`, `ROLE_GRANTED`, `AUDIT_LOGGING_DISABLED` | The IAM change happens |
| `BULK_DOWNLOAD` | 1000 MB or more downloaded |
| `PORT_SCAN` | 15 or more distinct destination ports |
| `LATERAL_FANOUT` | 15 or more distinct internal hosts contacted |
| `OUTBOUND_SPIKE` | `ML_DETECT_ANOMALIES` flags megabytes sent out, and they are at least 500 MB |
| `HIGH_OUTBOUND` | 2000 MB or more sent to external addresses |
| `THREAT_HIT` | The firewall reports a threat signature |

The nine entities are defined once, in `cyberhouse/entities.py`: the profile, and the script of what
each does this morning. After editing a profile there, run `uv run setup-tables --write-seed` to
re-render `sql/05-seed-entity-profile.sql`.

## What is not in this version

- **Beaconing and DNS tunnelling.** Both need per-destination timing, which is a separate feature table.
- **Password spraying across accounts.** Signals are keyed by the target user, not the source IP.
- **A threat-intelligence feed.** The natural next step is an upsert table of known bad addresses,
  joined in `pipeline/04` like the profile.
- **Agent tool calls.** The agent gets its context from Flink (the profile join and the running
  totals), the pattern proven in the earlier repos. Giving it a Lightning Tables lookup through MCP, so
  it can pull an entity's recent signals itself, is a follow-up.
- **Automated response.** The decision is a recommendation for an analyst.

## Repository layout

```
terraform/core/       cluster, Flink pool, API keys (and the environment and service accounts when new)
sql/                  Flink DDL for the raw log tables, the profile table and its seed, run in name order
pipeline/             normalisation, detection, the agent and its decisions, run in name order
docs/images/          screenshots
cyberhouse/
  deploy.py           uv run deploy
  destroy.py          uv run destroy
  infra.py            Confluent CLI and Terraform helpers
  setup_tables.py     uv run setup-tables
  pipeline.py         uv run pipeline
  entities.py         the nine entities: profile and what each does today
  simulator.py        uv run log-sim (the sample-data producer)
  detection.py        the pipeline's rules in plain Python, for the offline feed and the tests
  dashboard/          uv run dashboard (FastAPI, websocket, static page)
  setup_rtce.py       uv run setup-rtce
  config.py           reads .env (written by deploy)
tests/                uv run pytest
```

## Credits

The layout follows Confluent's
[quickstart-streamhouse](https://github.com/confluentinc/quickstart-streamhouse) Agentic Pit
Decisions lab. `terraform/core`, the dashboard structure and `setup-rtce` are adapted from that
repo (Apache-2.0). All log data is synthetic; the people, hosts and addresses are invented, and the
external IP addresses are from documentation ranges.
