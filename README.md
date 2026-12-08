# SOCRadar connector for DFIRe

Opens a [DFIRe](https://dfire.fi/) case for every new SOCRadar alarm, with the alarm's indicators,
and can mirror case close / reopen in DFIRe back onto the SOCRadar alarm.

```
SOCRadar Incident API v4 ──poll──▶ connector ──POST /api/cases/──────────────▶ DFIRe case
(alarms of your company)            (state     POST /api/cases/{id}/indicators/   + indicators
                                     file)
SOCRadar alarm status ◀──────────── optional ◀──GET /api/cases/ (changed)──── case closed / reopened
```

The connector runs on your side, next to DFIRe (Docker or Python). Nothing has to be installed in
SOCRadar, and DFIRe needs no plugin: the connector uses the REST APIs of both.

Tested with DFIRe 1.20.0 (a pre-release version of the connector also with 1.19.2).

## Setup, step by step

### 1. SOCRadar: API key and company ID

1. In the SOCRadar platform, open **Settings → API & Integrations → API Options**.
2. Copy the **company API key**. Your license must include the **Incident API** (XTI Professional,
   Enterprise or Premium, ASM Ultimate, BP Ultimate, Advanced Dark Web Ultimate).
3. Note your **company ID**: the number in the platform URL, `/app/company/<id>/...`.

Only if you will turn on write-back (step 5): the key's user needs the right to change alarm status.

### 2. DFIRe: service account and API key

1. Sign in to DFIRe as a superuser.
2. **Settings → User Accounts**: create a user for the connector, e.g. `svc-socradar`.
3. In its profile, check **Service Account** (API key only, no password or SSO login; this cannot
   be undone).
4. Give it a role that can create, view and edit cases and add indicators (Settings → Access Roles
   for a dedicated role).
5. Still in **Settings → User Accounts**, edit the account and create an **API key** in its API Keys
   section. Copy the key (it starts with `dfire_ak_` and is shown once). Keys expire: note the date.
6. Note the URL the connector will use to reach DFIRe, e.g. `https://dfire.example.com`.

DFIRe's own guide: [API access → Service Accounts](https://dfire.fi/docs/api-access.html).

### 3. Configure

```bash
git clone https://github.com/Radargoger/socradar-dfire-connector.git
cd socradar-dfire-connector
cp .env.example .env
chmod 600 .env
```

Fill in at least these four values in `.env`:

| Variable | Value |
|---|---|
| `SOCRADAR_API_KEY` | company API key from step 1 |
| `SOCRADAR_COMPANY_ID` | company ID from step 1 |
| `DFIRE_URL` | DFIRe URL from step 2 (not `localhost` when the connector runs in Docker) |
| `DFIRE_API_KEY` | DFIRe API key from step 2 |

Everything else has a default; see [Settings](#settings). Put a value with spaces or JSON in
single quotes, e.g. `DFIRE_CASE_TYPE='Ransomware Attack Incident'`: both Docker Compose and the
shell (`set -a; . ./.env`) read it that way.

### 4. Try it, then run it

Print what would be sent, without touching DFIRe:

```bash
docker compose run --rm socradar-dfire-connector --once --dry-run
```

Send at most 3 alarms, once, and check the cases in DFIRe:

```bash
docker compose run --rm socradar-dfire-connector --once --limit 3
```

Run it permanently (polls every 5 minutes, restarts with Docker):

```bash
docker compose up -d
docker compose logs -f
```

Without Docker (Python 3.9+):

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
set -a; . ./.env; set +a
.venv/bin/python socradar_dfire_connector.py --once --dry-run
.venv/bin/python socradar_dfire_connector.py            # poll forever
```

Other options: `--alarm-ids 123,456` pushes the given alarms and exits; `--no-writeback-check`
skips the DFIRe → SOCRadar pass; `-v` logs more; `--version`.

### 5. Optional: close SOCRadar alarms from DFIRe

Set `SOCRADAR_WRITEBACK=true`. When an analyst closes the case, the connector sets the alarm status
from the case's outcome verdict. When the case is reopened, the alarm is reopened (only alarms the
connector itself closed).

| DFIRe outcome verdict | SOCRadar alarm status |
|---|---|
| True Positive | RESOLVED |
| False Positive | FALSE_POSITIVE |
| Benign Positive | NOT_APPLICABLE |
| Indeterminate, Autoclosed, none | RESOLVED |

Change it with `DFIRE_VERDICT_STATUS_MAP`. With write-back off (the default) the connector only
logs what it would change (once per change and run), and applies those changes once you turn it on.

### 6. Optional: a DFIRe rule as a last guard against duplicates

The connector itself does not open a second case for an alarm (see [No duplicate cases](#no-duplicate-cases)).
If you run more than one connector against the same DFIRe, also turn on DFIRe's deduplication on
the attribute `socradar_alarm_id`: **Settings → Automation**, turn on **Deduplicate new cases**,
select **Matching attribute values for keys** with the key `socradar_alarm_id`, and save. A second case for the same alarm is then added to the open first case.
This setting applies to the whole DFIRe installation, so the connector leaves it to you.

## What the case contains

| SOCRadar alarm | DFIRe case |
|---|---|
| alarm title + asset | `title` (`[SOCRadar] …`, max 200 characters) |
| alarm type | playbook (`case_type`) by keyword, see below |
| alarm text, response, mitigation plan, technical details | `description` |
| risk level LOW / MEDIUM / HIGH / CRITICAL | `severity` low / medium / high / critical |
| alarm ID | `external_id` = `SOCRADAR-<id>`, attribute `socradar_alarm_id` |
| main / sub type, asset, notification ID | attributes `socradar_*`; main type also as a tag |
| alarm date | a timeline event |
| asset | an evidence item, only if `DFIRE_ASSET_ITEM_TYPE` is set |

Credentials, passwords, tokens, cookies, full leak content, log links and card CVV / expiry in the
alarm are never sent to DFIRe; card numbers only as their last four digits. See [SECURITY.md](SECURITY.md).

**Playbook.** The first keyword found in the alarm type picks the playbook; otherwise
"General Cyber Incident Under Investigation". Playbooks are matched by name at start; a renamed or
deleted playbook falls back to the default with a warning, and a missing default stops the
connector with the list of playbooks to choose from.

| Keyword in the alarm type | Playbook |
|---|---|
| phishing, impersonat | Phishing and Social Engineering Campaign |
| ransomware | Ransomware Attack Incident |
| malware, botnet, stealer | Malware Infection Incident |
| vulnerab, cve | Critical Vulnerability Response |
| supply chain, third party | Third Party and Supply Chain Incident |
| leak | Accidental Data Leak |
| ddos | Distributed Denial of Service Attack |
| fraud, card | Financial Fraud Incident |
| cloud, bucket | Cloud Security Incident |

Override with `DFIRE_CASE_TYPE_MAP`, e.g.
`DFIRE_CASE_TYPE_MAP='{"phishing": "My Phishing Playbook", "cve": 3}'`.

**Indicators** (`DFIRE_PUSH_INDICATORS=true`). Taken from the alarm's details by alarm type, added
with source `imported`, the configured TLP and a reference to the alarm:

| Alarm type | Field | Indicator | Classification |
|---|---|---|---|
| Impersonating Domain | lookalike domain | domain-name | suspicious |
| Impersonating Domain | hosting IP | ipv4-addr | unknown |
| Phishing Domain | phishing domain | domain-name | suspicious |
| Social Media | fake profile URL | url | suspicious |
| Mobile App Risk | app URL | url | suspicious |
| Dark Web Suspicious Content | source link | url | suspicious |
| Code Repository | repository URL | url | unknown |
| Vulnerability | CVEs | software | unknown |
| any | compromised IPs / domains | ipv4-addr / domain-name | unknown |

Your own assets are never sent as indicators, and links into SOCRadar are skipped.

## Which alarms are pulled

Every `CONNECTOR_POLL_SECONDS` (default 300) the connector asks SOCRadar for the alarms in a window
that starts `SOCRADAR_OVERLAP_MINUTES` (default 60) before the previous poll ended. The first run
looks back `SOCRADAR_LOOKBACK_DAYS` (default 1). All pages are read.

| `SOCRADAR_WINDOW` | Picks up |
|---|---|
| `approved` (default) | alarms **approved** in the window, also old alarms approved late. Unapproved alarms never come. |
| `created` | alarms **created** in the window, approved or not |

`SOCRADAR_STATUSES` (default `OPEN`) and `SOCRADAR_SEVERITIES` (default all) filter the alarms.

## No duplicate cases

1. **State file.** Each alarm is recorded as soon as its case exists, before indicators are added,
   and skipped from then on. The overlapping windows cannot open a second case.
2. **DFIRe is read at start.** Every case with `external_id` `SOCRADAR-<id>` (open, closed or
   archived) that the connector's own DFIRe account created is added to the state. A lost state file
   or a new machine does not re-create cases. A case someone else typed that ID into is ignored. If
   you move the connector to another service account, put the old account's user ID in
   `DFIRE_TRUSTED_USER_IDS`.
3. **Optional DFIRe rule** (step 6), for several connectors on one DFIRe.

With Docker the state file is on the `connector-state` volume.

## Settings

All settings are environment variables; `.env.example` lists them with comments.

| Variable | Default | |
|---|---|---|
| `SOCRADAR_BASE_URL` | `https://platform.socradar.com/api` | |
| `SOCRADAR_API_KEY`, `SOCRADAR_COMPANY_ID` | | required |
| `SOCRADAR_STATUSES` | `OPEN` | comma-separated |
| `SOCRADAR_SEVERITIES` | all | comma-separated: LOW, MEDIUM, HIGH, CRITICAL |
| `SOCRADAR_LOOKBACK_DAYS` | `1` | first run |
| `SOCRADAR_WINDOW` | `approved` | or `created` |
| `SOCRADAR_OVERLAP_MINUTES` | `60` | |
| `DFIRE_URL`, `DFIRE_API_KEY` | | required |
| `DFIRE_VERIFY_TLS` | `true` | |
| `DFIRE_CASE_MODE` | `investigation` | or `incident` |
| `DFIRE_CASE_TYPE` | General Cyber Incident Under Investigation | playbook name or ID |
| `DFIRE_CASE_TYPE_MAP` | built-in | JSON keyword → playbook |
| `DFIRE_LEAD_INVESTIGATOR` | | DFIRe user ID |
| `DFIRE_ASSET_ITEM_TYPE` | | item type ID for the alarm's asset |
| `DFIRE_PUSH_INDICATORS` | `true` | |
| `DFIRE_DEFAULT_TLP` | `amber` | clear, green, amber, amber_strict, red |
| `DFIRE_TAGS` | `socradar` | comma-separated |
| `SOCRADAR_WRITEBACK` | `false` | |
| `DFIRE_VERDICT_STATUS_MAP` | built-in | JSON verdict → status |
| `DFIRE_TRUSTED_USER_IDS` | | earlier connector accounts, comma-separated user IDs |
| `CONNECTOR_STATE_FILE` | `state/socradar_dfire_state.json` | `/data/…` in Docker |
| `CONNECTOR_POLL_SECONDS` | `300` | |

## Troubleshooting

| Message | Meaning |
|---|---|
| `Missing environment variables: …` | `.env` is not filled in or not loaded |
| `DFIRe check failed: 401` | wrong or expired DFIRe API key |
| `DFIRE_CASE_TYPE '…' is not a playbook in this DFIRe` | pick one of the playbooks the message lists |
| `SOCRadar error: …` | the SOCRadar API refused the request (key, company ID, parameters) |
| `DFIRe busy (429)` | DFIRe limits concurrent API-key requests; the connector waits and retries |
| `alarm … -> dropped` | a DFIRe drop rule refused the case |
| `alarm … -> deduplicated CASE-…` | DFIRe added the alarm to an open case (step 6) |

## Security

What is sent, what is kept and the trust model: [SECURITY.md](SECURITY.md). Report issues
privately through **Security → Report a vulnerability**.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

The tests use synthetic alarms and an in-memory DFIRe; they need no keys. For a local DFIRe to
test against, see [docs/testing.md](docs/testing.md).

## License

MIT, see [LICENSE](LICENSE).
