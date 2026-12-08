"""DFIRe case close / reopen -> SOCRadar alarm status."""
from __future__ import annotations

from datetime import datetime

import socradar_dfire_connector as c
from conftest import FakeDFIRe, FakeSOCRadar, alarm


def setup(cfg, writeback):
    cfg.writeback = writeback
    sr, df = FakeSOCRadar([alarm(1)]), FakeDFIRe()
    state = c.State(cfg.state_file)
    c.poll_once(cfg, state, sr, df)
    return sr, df, state


def test_writeback_off_changes_nothing_and_keeps_the_change_pending(cfg):
    sr, df, state = setup(cfg, writeback=False)
    df.cases[0].update(status="CLOSED", outcome_verdict_name="False Positive", updated_at="2026-01-05T00:00:00Z")
    assert c.sync_back(cfg, state, sr, df) == 0
    assert sr.status_calls == []
    assert datetime.fromisoformat(state.data["writeback_since"]) < datetime.fromisoformat("2026-01-05T00:00:00+00:00")


def test_closed_case_sets_mapped_status_once(cfg):
    sr, df, state = setup(cfg, writeback=True)
    df.cases[0].update(status="CLOSED", outcome_verdict_name="False Positive")
    assert c.sync_back(cfg, state, sr, df) == 1
    assert sr.status_calls[0][:2] == ([1], "FALSE_POSITIVE")
    assert c.sync_back(cfg, state, sr, df) == 0  # already synced


def test_unknown_verdict_resolves(cfg):
    sr, df, state = setup(cfg, writeback=True)
    df.cases[0].update(status="CLOSED", outcome_verdict_name="Something New")
    c.sync_back(cfg, state, sr, df)
    assert sr.status_calls[0][1] == "RESOLVED"


def test_reopen_reverts_only_alarms_the_connector_closed(cfg):
    sr, df, state = setup(cfg, writeback=True)
    c.sync_back(cfg, state, sr, df)  # open case, never synced: nothing to revert
    assert sr.status_calls == []
    df.cases[0]["status"] = "CLOSED"
    c.sync_back(cfg, state, sr, df)
    df.cases[0]["status"] = "OPEN"
    c.sync_back(cfg, state, sr, df)
    assert [call[1] for call in sr.status_calls] == ["RESOLVED", None]  # None = revert to OPEN


def test_writeback_off_logs_each_change_once(cfg, caplog):
    sr, df, state = setup(cfg, writeback=False)
    df.cases[0].update(status="CLOSED", updated_at="2026-01-07T00:00:00Z")
    c._logged_pending.clear()
    with caplog.at_level("INFO", logger="socradar-dfire"):
        for _ in range(3):
            c.sync_back(cfg, state, sr, df)
    assert sum("would set" in r.message for r in caplog.records) == 1
