# Confluent Cyberhouse

A real-time agent that reads security logs from firewalls and identity systems and decides what each
unusual event means: ordinary work, something to watch, or an attack in progress that should be
contained now.

Built on the Confluent Streamhouse: **Flink SQL** detects, a **Streaming Agent** decides, and
**Lightning Tables** are both what the agent looks things up in and what the dashboard is served from.

![Confluent Cyberhouse dashboard from a live run, served by Lightning Tables: a tile for each of 80 users and hosts coloured by the agent's decision, and the selected entity's attack chain and live activity](docs/images/dashboard.png)

## The idea

Large organisations rarely miss an attack because no alert fired. They miss it because every step
looked legitimate on its own: a login with a valid password, a new API key, a file download. The
alerts sit in different tools and nobody joins them in time.

Confluent Cyberhouse joins them as they happen. Flink computes cheap signals per user and per host and keeps a
running history for each. A streaming agent judges every signal against that history, against what
the organisation expects of that entity, and against two live tables it queries itself: its own
earlier decisions, and the list of known bad addresses.

| Decision | When |
|---|---|
| `IGNORE` | The profile explains the signal: approved travel, the authorised scanner, the scheduled backup, a mistyped password |
| `WATCH` | A weak signal nothing explains, with no follow-on yet |
| `ESCALATE_SOC` | A serious event nothing explains, with no damage shown yet |
| `RECOMMEND_CONTAIN` | Evidence of compromise plus damage under way: a new API key or bulk download after a credential attack, a large transfer after a host probed the network, or a transfer to an address in threat intel |

The same signal gets different decisions for different entities. That is the point:

| Signal | Ignored for | Acted on for |
|---|---|---|
| Login from a new country | Asha Rao, on approved travel to Singapore | Meera Iyer, after 20 failed logins and 4 denied MFA prompts |
| Dozens of internal hosts contacted | `sec-scanner-01`, the authorised scanner, in its scan hour | `fin-ws-023`, a finance workstation |
| Gigabytes sent out | `backup-srv-01`, to the backup provider, in its backup hour | `fin-ws-023`, to an address threat intel lists |
| Failed logins | Vikram Nair: three, then a login from his own laptop | Meera Iyer: twenty from Romania, no login yet |

## Where it sits next to a SIEM

Confluent Cyberhouse is a triage layer in front of a SIEM, not a replacement for one. The SIEM keeps the full
history and stays the place analysts work. Confluent Cyberhouse takes the same logs on a parallel path,
decides in seconds, and can hand the SIEM a short list of decisions.

![Log sources send all logs to the SIEM and, in parallel, through Confluent Cyberhouse, which triages them on the stream and sends its decisions to the SIEM](docs/images/siem-position.svg)

| | Confluent Cyberhouse | SIEM |
|---|---|---|
| Works on | Events as they arrive | Events after they are indexed |
| Typical delay | Seconds | Minutes, set by the rule schedule |
| Keeps | Running state per user and host, for today | Months of searchable history |
| AI step | An agent judges each signal, with live lookups | Triage of alerts after rules fire |
| Output | Ignore, watch, escalate or contain, with a reason | Alerts, cases, investigations, response |
| Tied to | No SIEM vendor | One vendor's platform |

A SIEM also does what Confluent Cyberhouse does not attempt: prebuilt detection content for many more attack
techniques, search across history, case management, endpoint agents and compliance reporting.

The dashed arrow is designed but not configured in this build. Decisions would reach Splunk,
Microsoft Sentinel or Elastic through one managed sink connector on `security_actions`.

## How it works

![Log sources feed raw topics; Flink SQL normalises and detects; a streaming agent judges each signal and looks up Lightning Tables; the dashboard queries Lightning Tables](docs/images/architecture.svg)

The same flow with the topic and table names:

```
log-sim ─┬─► raw_paloalto ─┐
         ├─► raw_cisco ────┼─► security_events ─► entity_features ─► entity_signals ─► cyber_sentinel ─► security_actions
         └─► raw_identity ─┘   one common          5 s windows,       windows worth      streaming agent        │
                               schema              counts, ML spike,  judging, joined         │  ▲              │
                                                   running totals     with the profile        │  │ queryData    │
                                                                                              ▼  │ (MCP)        ▼
                                                              Lightning Tables:   threat_intel, security_actions, entity_profile,
                                                                                  entity_signals, entity_features
                                                                                              ▲
                                                                              dashboard (every number is a query)
```

And as Stream Lineage in the Confluent Cloud Console draws it, from a real run:

![Stream Lineage for the cluster: the producer writes three raw topics, a Flink statement merges them into security_events, further statements produce entity_features, entity_signals and security_actions, with entity_profile and threat_intel seeded by their own statements](docs/images/stream-lineage.png)

Left to right: the producer and the three raw topics, the normalising statement and `security_events`,
then `entity_features`, `entity_signals` (joined with `entity_profile`) and `security_actions`. The
labels are small at this size; open Stream Lineage for your own cluster to explore it.

**Flink normalises and detects, the agent judges, Lightning Tables serve.**

1. **`security_events`**: Palo Alto, Cisco ASA and identity logs arrive with different field names
   and codes. One `INSERT` maps all three to a common schema. Nothing downstream knows the vendors.
2. **`entity_features`**: Flink groups each entity's events into 5-second windows and counts what
   matters: failed logins, denied MFA prompts, IAM changes, ports and internal hosts touched,
   megabytes sent out. `ML_DETECT_ANOMALIES` flags an outbound spike. Running totals carry each
   entity's history forward.
3. **`entity_signals`**: only the flagged windows go on, each joined to the entity's profile. Thirteen
   signal types, listed under [Data model](#data-model).
4. **`cyber_sentinel`**: a Streaming Agent on Claude hosted in Confluent. Before it decides, it calls
   `queryData` on the Real-Time Context Engine (the MCP server in front of Lightning Tables) twice:
   - `security_actions`: what it already decided about this entity today. This is the agent's memory.
   - `threat_intel`: whether the destination address is a known bad one.

   `security_actions` holds its decision, the attack stage, the reason, the next step for the
   analyst, and its own account of what the lookups returned.
5. **The dashboard** reads five Lightning Tables with plain queries. It has no Kafka consumer and no
   database of its own: the tables Flink writes are the tables the page reads.

### The dashboard

The simulated organisation has 80 users and hosts. Seven do something worth a look; the rest work
normally, which is what an organisation looks like.

- **The funnel** across the top: logs analysed, windows Flink flagged, decisions that need a person,
  and signals the agent explained and ignored.
- **The estate grid**: one tile per user (round) and host (square), grouped by department and
  coloured by the agent's decision. Hover a tile for its latest event. Click the chips to show only
  one kind.
- **The detail panel**: click any tile, or a row in the lists, for that entity's chain of events in
  plain words with the agent's reasoning at each step, what the agent looked up, and a chart of its
  data volume per window against the most the anomaly detector expected. With the live feed, the
  chart is a key lookup on the `entity_features` Lightning Table, and the panel shows how long it took.
  The most urgent incident opens by itself until you pick something.
- **Add to threat intel**: the one button that writes. See the live-context demo below.

![The detail panel for hr-ws-011: its chain, what the agent looked up, the Add to threat intel button and its outbound data chart, with a hover card open on the grid](docs/images/dashboard-detail.png)

### What Lightning Tables do here

| Table | Kind | Read by the agent | Read by the dashboard |
|---|---|---|---|
| `threat_intel` | upsert, by address | yes, before every decision about outbound traffic | yes |
| `security_actions` | append | yes, its earlier decisions for the entity | yes, the incidents |
| `entity_profile` | upsert, by entity | no (Flink joins it into the signal) | yes |
| `entity_signals` | append | no | yes, what is waiting for the agent |
| `entity_features` | append | no | yes: logs analysed, the clock, and a key lookup by `entity_id` when you click a tile |

### The live-context demo

`hr-ws-011` starts sending half a gigabyte a minute to `198.51.100.200` at 10:55. Nothing explains
it and nothing else has happened on that host, so the agent says `WATCH`. Select it and click **Add
198.51.100.200 to threat intel** (or run `uv run threat-intel add 198.51.100.200`). The
row lands in the upsert table, the Lightning Table reflects it, and the agent's next lookup finds
it: the next decision is `RECOMMEND_CONTAIN`, naming the category you gave. No statement restarts
and nothing is redeployed. The agent was not told; it looked.

### Design choices worth knowing

- **The agent never sees raw log text.** It gets counts, flags and the profile. Threat names,
  resource paths and other strings an attacker can influence stay in the raw topics, which closes the
  obvious prompt-injection route.
- **The agent is advisory.** It recommends containment; it does not disable accounts or isolate
  hosts. Acting on a decision is a separate system and is not part of this project.
- **The button changes the agent's context, not its decision.** The only write the dashboard makes
  is a row in `threat_intel`.
- **A fallback exists.** `uv run pipeline --no-tools` builds the same agent without the lookups, and
  `uv run dashboard --source kafka` reads the topics directly, in case MCP tools or the Lightning
  query API are not available to your organization.

### From sample data to real logs

`log-sim` writes to the three raw topics directly. In production the same topics are fed by collectors,
and nothing downstream changes:

| Source | How it reaches Confluent Cloud |
|---|---|
| Palo Alto, Cisco and other network devices | They push syslog, so something must listen inside the network: a self-managed Kafka Connect worker with the **Syslog Source** connector (or **Splunk S2S Source** where Splunk forwarders already exist), or a log shipper with a Kafka output. There is no fully managed connector for this. |
| Cloud audit logs | Fully managed sources: **Amazon CloudWatch Logs**, **Amazon S3**, **Azure Event Hubs**, **Google Cloud Pub/Sub** |
| Identity providers and SaaS audit logs | Fully managed **HTTP Source** (API polling) or **Webhook Source** |
| Decisions out to the SIEM | Fully managed sinks: **Splunk**, **Azure Log Analytics** (Microsoft Sentinel), **OpenSearch**, **Elasticsearch**, **ServiceNow**, **HTTP** |

## What you need

- A **Confluent Cloud account** with a payment method. To create a new environment your user needs
  OrganizationAdmin; to deploy into an environment you already have, EnvironmentAdmin on it is enough.
- Your organization must be able to use **Confluent-hosted models**, **Streaming Agents** (Open
  Preview) and **Lightning Tables** (AWS only).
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

About 30 minutes, 10 of them waiting for deploy. Run every command from the repo folder.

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
4. creates the `raw_paloalto`, `raw_cisco`, `raw_identity`, `entity_profile` and `threat_intel`
   tables, and seeds 80 entity profiles and three known bad addresses.

**You should see** `Confluent Cyberhouse is deployed`, with the **catalog** and **database** names to use in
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

It submits the nine files in [`pipeline/`](pipeline) in order and waits for each to start:

| File | Creates | What it does |
|---|---|---|
| `01-security-events-table.sql` | `security_events` | The common schema, with its own watermark |
| `02-normalise.sql` | a running `INSERT` | Maps Palo Alto, Cisco and identity logs to the common schema |
| `03-entity-features.sql` | `entity_features` | 5-second windows per entity, outbound spike from `ML_DETECT_ANOMALIES`, running totals |
| `04-entity-signals.sql` | `entity_signals` | Flagged windows joined to the entity profile |
| `05-model-cyber-llm.sql` | `cyber_llm` | Claude hosted in Confluent; no key |
| `06-connection-lightning.sql` | `cyber_rtce` | The connection to the Real-Time Context Engine, with the Global API key from `.env` |
| `07-tool-lightning-lookup.sql` | `lightning_lookup` | The agent's one tool: `queryData` on Lightning Tables |
| `08-agent-cyber-sentinel.sql` | `cyber_sentinel` | The streaming agent, its two lookups and its decision rules |
| `09-security-actions.sql` | `security_actions` | Runs the agent on each signal and splits the answer into columns |

**You should see** nine lines starting with `ok`, four of them `RUNNING`.

The connection statement carries the Global API key, so `uv run pipeline` fills it in from `.env` at
submit time and deletes that statement once it has run. `--dry-run` prints the placeholders, never the key.

### Step 5: Enable the Lightning Tables

In the Console, open [Topics](https://confluent.cloud/go/topics), select your environment and
cluster, and click **+ Enable** in the **Lightning Tables** column for these five topics:

- `threat_intel` and `security_actions` (the agent looks these up)
- `entity_profile`, `entity_signals` and `entity_features` (the dashboard reads all five)

Each takes a couple of minutes. Wait for **Lightning Table is enabled** on all five, then check:

```bash
uv run setup-rtce --check     # should list the five topics
uv run threat-intel list      # should print three addresses
```

Do this **before** starting the logs, so the agent's first lookups have something to read.

### Step 6: Open the dashboard

In a **second terminal**:

```bash
uv run dashboard
```

It opens http://localhost:8004 and says **Served by Lightning Tables** top right. If a table is not
enabled yet, the page names it. If the port is taken, add `--port 8009`.

### Step 7: Start the logs

In a **third terminal**:

```bash
uv run log-sim
```

One real second is one minute at the office: 08:00 to 11:45 in 3 minutes 45 seconds. The first 60
seconds are quiet on purpose, while the anomaly detector learns each host's normal traffic. For a
calmer demo, `uv run log-sim --seconds-per-minute 2` takes 7.5 minutes.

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
| 10:50–11:10 | `fin-ws-023` (Palo Alto) | 800 MB a minute to `198.51.100.77`, which threat intel lists | `RECOMMEND_CONTAIN`, exfiltration |
| 10:55–11:40 | `hr-ws-011` (Palo Alto) | 450 MB a minute to `198.51.100.200`, which nobody has flagged | `WATCH`, until you add the address |
| all morning | the other 72 users and hosts | Ordinary work | nothing to judge |

By the end: about 20,000 logs from 80 entities, about 21 windows flagged, four incidents, and six
signals explained and ignored. On the grid, 72 tiles stay grey.

### Step 8: Change the agent's context while it runs

When the `hr-ws-011` tile in the HR row turns ochre (10:59 at the office), click it, then click
**Add 198.51.100.200 to threat intel**. Or run:

```bash
uv run threat-intel add 198.51.100.200 --category "exfiltration drop site"
```

The agent re-checks that host at 11:04, 11:19 and 11:34. Its first decision after your click is
`RECOMMEND_CONTAIN`: the tile turns crimson, and the panel's "the agent looked up" line names the category.

### Step 9: Check the data in Flink SQL

In the Flink SQL workspace, with the catalog and database deploy printed:

```sql
SELECT entity_id, office_clock, signals, decision, attack_stage, reason, context_used
FROM `security_actions`
WHERE decision <> 'IGNORE';
```

To see the flow as a graph, open **Stream Lineage** for the cluster in the Console. It should match
the lineage picture under [How it works](#how-it-works).

### Step 10: Ask Claude about the incidents

The same Real-Time Context Engine the agent uses can serve Claude Code:

```bash
uv run setup-rtce            # registers the MCP server with Claude Code
claude                       # start Claude Code in this folder
```

In Claude Code, run `/mcp` and check that `cyberhouse-rtce` shows as connected. Then ask:

```text
Which entities did the Cyber Sentinel agent want contained this morning, and why?
```

Claude Code answers from the live `security_actions` Lightning Table. This is from a real run of the
pipeline on Confluent Cloud:

![Claude Code answering the question from the security_actions topic: it names Meera Iyer's account and fin-ws-023 as the two entities the agent wanted contained, with the evidence and recommended action for each](docs/images/claude-code-rtce.png)

```text
Write the incident timeline for meera.iyer from the live data, one line per attack stage.
```

![Claude Code calling cyberhouse-rtce and writing Meera Iyer's incident timeline: credential access, initial access, persistence and exfiltration, each with its time and the agent's decision](docs/images/claude-code-timeline.png)

### Step 11: Run it again, or tear it down

```bash
uv run pipeline --reset     # fresh pipeline; then run log-sim again
uv run destroy              # remove everything deploy created
```

Stop `log-sim` and the dashboard with Ctrl-C first. Reset the pipeline before every new run: the
running totals count from when the pipeline started. After a reset, the pipeline's topics are new,
so **enable the Lightning Tables on `security_actions`, `entity_signals` and `entity_features` again**.
To remove an address you added, run `uv run setup-tables --drop` and `uv run setup-tables`.

## First run checklist

None of this has run on a cluster yet. In the order you will meet them:

| Where | What is new | If it fails |
|---|---|---|
| `pipeline/02` | `INSERT ... UNION ALL` across three tables | Split into three `INSERT` statements |
| `pipeline/03` | `COUNT(DISTINCT ...)` inside the window, and `SUM(...) OVER` next to `ML_DETECT_ANOMALIES` | Move the running totals into their own statement |
| `pipeline/06` | `CREATE CONNECTION` of type `mcp_server` with `username`/`password` and `STREAMABLE_HTTP` | Create it with `confluent flink connection create`, as the Streamhouse quick start does, then rerun `uv run pipeline` |
| `pipeline/08` | The agent calling `queryData` | Check `raw_response` in `security_actions`; fall back to `uv run pipeline --reset --no-tools` |
| `uv run dashboard` | The Lightning query API (`sql.<region>.aws.confluent.cloud/query/v1`), polled every 2 seconds and on every click | Use `uv run dashboard --source kafka` |
| `uv run threat-intel add` | Writing an Avro key and value to an upsert table from Python | Insert the row in the SQL workspace: `INSERT INTO threat_intel VALUES (...)` |

## Try it without a Confluent account

```bash
uv run dashboard --mock            # the dashboard on a built-in offline feed
uv run log-sim --dry-run --fast    # print the sample logs
uv run setup-tables --dry-run      # print the table SQL
uv run pipeline --dry-run          # print the pipeline SQL
uv run pytest                      # 87 checks, no network
```

The offline feed plays the same morning and applies the same thresholds in plain Python
(`cyberhouse/detection.py`), with a rule standing in for the agent and its two lookups. The **Add to
threat intel** button works there too.

## Commands

| Command | What it does |
|---|---|
| `uv run deploy` | Builds everything from your Confluent login. Safe to run again. `--environment env-xxxxx` uses an existing environment; `--region` picks another AWS region. |
| `uv run destroy` | Deletes what deploy created and the local `.env`. An existing environment is kept. |
| `uv run setup-tables` | Creates the five source tables and seeds the profiles and threat intel. Deploy runs it; safe to run again. `--drop` drops them first. |
| `uv run pipeline` | Submits `pipeline/*.sql` in order. `--reset` rebuilds, `--drop` removes, `--no-tools` builds the agent without its lookups. |
| `uv run log-sim` | The sample-data producer: streams one morning. `--seconds-per-minute 2` slows it, `--seed 7` changes the noise. |
| `uv run threat-intel` | `list` prints the known bad addresses; `add <ip> --category "..."` adds one while the demo runs. |
| `uv run dashboard` | Live dashboard at http://localhost:8004, served by Lightning Tables. `--source kafka` consumes the topics, `--mock` runs it offline, `--port` changes the port. |
| `uv run setup-rtce` | Connects Claude Code to your Lightning Tables. `--check` only tests, `--remove` unregisters. |
| `uv run pytest` | Checks the scenarios and that the SQL, the code and the dashboard agree. |

## Troubleshooting

- **Deploy fails partway.** Fix the cause it prints and run `uv run deploy` again; it picks up where it stopped.
- **`uv run pipeline` says a table already exists.** An earlier run built it. Use `uv run pipeline --reset`.
- **The page says "Enable a Lightning Table on ...".** Do Step 5 for the topics it names. After a
  pipeline reset the pipeline's three topics need enabling again.
- **The page says the Global API key was rejected, or HTTP 403.** Run `uv run deploy` again to
  rewrite `.env`. If 403 persists, the query API may not be enabled for your organization: use
  `uv run dashboard --source kafka`.
- **`context_used` says a lookup failed.** The Lightning Table on `threat_intel` or
  `security_actions` is not enabled, or was enabled after the logs started. Enable it and run again.
- **`decision` is NULL in `security_actions`.** Look at `raw_response` and `agent_status` in the same
  row. An empty response usually means Confluent-hosted models or Streaming Agents are not enabled
  for your organization. A response that stops mid-lookup means the agent ran out of iterations:
  raise `max_iterations` in `pipeline/08`.
- **`entity_features` stays empty.** Check `SELECT * FROM security_events` returns rows from all three
  `log_source` values. If it is empty, the normalising `INSERT` (statement `cyberhouse-pipeline-02-normalise`)
  is not running.
- **No outbound spike at 09:15.** The detector needs a quiet minute first. Run `uv run pipeline --reset`,
  then start `uv run log-sim` from its default 08:00. `HIGH_OUTBOUND` is a plain threshold and still fires.
- **Windows are missing events.** The logs were started before the pipeline, so the `INSERT` read a
  backlog out of order. Run `uv run pipeline --reset`, then `uv run log-sim`.
- **`entity_signals` is empty but `entity_features` has flagged rows.** Check
  `SELECT * FROM entity_profile` returns 80 rows; if not, run `uv run setup-tables`.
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

`threat_intel` (upsert by `indicator`): `category`, `note`, `added_by`.

`security_actions` (append): `entity_id`, `office_clock`, `signals`, `top_external_dst`, `decision`,
`attack_stage`, `reason`, `recommended_action`, `context_used`, plus `agent_status` and `raw_response`.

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

The 80 entities are defined once, in `cyberhouse/entities.py`: nine scripted ones with a profile and
a script of what each does this morning, and 71 generated ones that work normally. The threat-intel seed is in `cyberhouse/intel.py`. After editing either, run
`uv run setup-tables --write-seed` to re-render the two seed files in `sql/`.

## Repository layout

```
terraform/core/       cluster, Flink pool, API keys (and the environment and service accounts when new)
sql/                  Flink DDL for the raw log tables, entity_profile, threat_intel and their seeds, run in name order
pipeline/             normalisation, detection, the agent's tool, the agent and its decisions, run in name order
docs/images/          screenshots and the two architecture diagrams
cyberhouse/
  deploy.py           uv run deploy
  destroy.py          uv run destroy
  infra.py            Confluent CLI and Terraform helpers
  setup_tables.py     uv run setup-tables
  pipeline.py         uv run pipeline
  entities.py         the 80 entities: profile and what each does today
  simulator.py        uv run log-sim (the sample-data producer)
  intel.py            uv run threat-intel, and the threat-intel seed
  lightning.py        Lightning Tables query client
  detection.py        the pipeline's rules in plain Python, for the offline feed and the tests
  dashboard/          uv run dashboard (FastAPI, websocket, static page; Lightning, Kafka and mock feeds)
  setup_rtce.py       uv run setup-rtce
  config.py           reads .env (written by deploy)
tests/                uv run pytest
```

## Credits

The layout follows Confluent's
[quickstart-streamhouse](https://github.com/confluentinc/quickstart-streamhouse) Agentic Pit
Decisions lab. `terraform/core`, the dashboard server structure and `setup-rtce` are adapted from
that repo (Apache-2.0). All log data is synthetic; the people, hosts and addresses are invented, and
the external IP addresses are from documentation ranges.
