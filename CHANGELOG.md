# Changelog

## 1.0.0 - 2026-12-08

- SOCRadar alarm → DFIRe case, with indicators by alarm type.
- Poll window on the approval time (default) or the creation date, with overlap.
- No duplicate cases: state file, cases read from DFIRe at start, optional DFIRe dedup rule.
- Playbooks matched by name; a missing default playbook stops the connector with the choices.
- Optional write-back: DFIRe case close / reopen → SOCRadar alarm status.
- Docker image (non-root, state on `/data`), Docker Compose file.
- Tested with DFIRe 1.20.0.
- Write-back logs a pending change once per run while it is off.
- Alarm details are redacted at every level: secrets, tokens, cookies, CVV dropped, card numbers masked.
- At start, only cases created by the connector's own DFIRe account are trusted.
