# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub: **Security → Report a vulnerability** on
this repository. Do not open a public issue. We answer within five working days.

## What the connector sends and keeps

- **Never sent to DFIRe:** passwords and credential lists, tokens, cookies, session data, API and
  private keys, full leak content and log links, card CVV/CVC, PIN and expiry. Card numbers are sent
  only as their last four digits. Keys are matched by name at every level of the alarm details.
- **Secrets** (`SOCRADAR_API_KEY`, `DFIRE_API_KEY`) come from the environment only. They are sent
  only as request headers to the configured SOCRadar and DFIRe URLs and are never logged. Keep `.env`
  at mode `600` and out of version control.
- **State file:** alarm IDs and DFIRe case IDs and numbers; no alarm content and no keys.
- **TLS:** certificate checks are on; `DFIRE_VERIFY_TLS=false` turns them off for DFIRe only and
  should be used only for tests.

## Trust between the systems

- At start, only `SOCRADAR-<id>` cases created by the connector's own DFIRe account (or the accounts
  in `DFIRE_TRUSTED_USER_IDS`) are taken as cases of that alarm. A case someone else created with that
  external ID neither hides the alarm nor changes it in SOCRadar.
- With `SOCRADAR_WRITEBACK=true`, whoever can close or reopen a connector case in DFIRe changes the
  status of its SOCRadar alarm(s), including alarms DFIRe deduplicated into that case. Give DFIRe case
  rights accordingly. Write-back is off by default.
- Use a DFIRe **service account** with only the rights the connector needs, and a SOCRadar key whose
  user may change alarm status only if write-back is on.
