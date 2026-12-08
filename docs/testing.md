# Testing against a local DFIRe

## Local DFIRe

`scripts/local-dfire.sh` installs the official DFIRe release bundle with the bundled PostgreSQL on
`http://localhost:8080` (Docker Desktop must be running; 90-day evaluation without a licence):

```bash
./scripts/local-dfire.sh                 # latest release into ./dfire-local
DFIRE_VERSION=1.20.0 ./scripts/local-dfire.sh
```

Then sign in, accept the licence agreement, create a service account and an API key for it.
`dfire-local/` holds the admin password and is git-ignored.

Upgrade an existing local install with DFIRe's installer, run from `dfire-local/`:
`./install.sh --upgrade` (get it from `https://dfire.fi/install.sh`).

## Connector in Docker against the local DFIRe

`localhost` inside the connector container is the container itself, and DFIRe only accepts the
host names in its `ALLOWED_HOSTS`. Share the network of DFIRe's frontend container instead:

```bash
docker build -t socradar-dfire-connector:dev .
docker run --rm --network container:dfire_frontend_prod --env-file .env \
  -e DFIRE_URL=http://localhost -v sdc-state:/data socradar-dfire-connector:dev --once
```

## Checks before a release

| Check | Expected |
|---|---|
| `pytest -q` | all pass |
| `--once --dry-run` | case and indicator payloads printed, nothing sent |
| `--once` twice | cases opened on the first run only |
| close a connector case, delete the state file, `--once` | no new case (DFIRe is read at start) |
| DFIRe dedup rule on, POST the same alarm again | `deduplicated` into the open case |
| `SOCRADAR_WRITEBACK=false`, close a case | log line `[writeback off] would set …`, no change in SOCRadar |
| Docker image `--once` | state on the `/data` volume, runs as user `connector` |

Write-back changes alarms on the SOCRadar platform: test it on one alarm, then revert it
(`POST /company/{id}/alarms/status/revert`).

## Last run

DFIRe 1.20.0 (2026-12-08): unit tests 25 passed (Python 3.9, 3.12, 3.13 in CI); first poll opened 4 cases with indicators,
second poll none; with the state file deleted and one connector case closed, none; DFIRe dedup rule
on, a forced second POST was `deduplicated`; the Docker image ran as `connector` and kept its state
on `/data`. From a fresh clone, the README's Docker Compose and Python commands ran with a
quoted playbook name and JSON map in `.env`. Not rerun on 1.20.0: write-back applied to SOCRadar
(it was tested once on 1.19.2 with the pre-release code, on one alarm, then reverted).
