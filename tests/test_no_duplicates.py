"""One alarm, one DFIRe case: overlapping polls, failed indicator calls, lost state, two connectors."""
from __future__ import annotations

import pytest

import socradar_dfire_connector as c
from conftest import FakeDFIRe, FakeSOCRadar, alarm


def test_overlapping_polls_open_one_case(cfg):
    sr, df = FakeSOCRadar([alarm(1), alarm(2)]), FakeDFIRe()
    state = c.State(cfg.state_file)
    c.poll_once(cfg, state, sr, df)
    c.poll_once(cfg, state, sr, df)  # same alarms again (overlap)
    assert len(df.cases) == 2 and df.created_for(1) == 1


def test_second_poll_starts_before_the_first_ended(cfg):
    sr, df = FakeSOCRadar([]), FakeDFIRe()
    state = c.State(cfg.state_file)
    c.poll_once(cfg, state, sr, df)
    c.poll_once(cfg, state, sr, df)
    first_end, (second_start, _) = sr.windows[0][1], sr.windows[1]
    assert (first_end - second_start).total_seconds() == pytest.approx(cfg.overlap_minutes * 60, abs=5)


def test_case_is_recorded_before_indicators(cfg):
    sr, df = FakeSOCRadar([alarm(1)]), FakeDFIRe()
    df.fail_indicators = True
    state = c.State(cfg.state_file)
    with pytest.raises(RuntimeError):
        c.poll_once(cfg, state, sr, df)
    df.fail_indicators = False
    c.poll_once(cfg, c.State(cfg.state_file), sr, df)  # restart after the failure
    assert df.created_for(1) == 1


def test_lost_state_is_rebuilt_from_dfire(cfg):
    sr, df = FakeSOCRadar([alarm(1), alarm(2), alarm(3)]), FakeDFIRe()
    c.poll_once(cfg, c.State(cfg.state_file), sr, df)
    df.cases[0]["status"] = "CLOSED"  # closed cases count too
    cfg.state_file.unlink()
    state = c.State(cfg.state_file)
    assert c.seed_from_dfire(state, df) == 3
    c.poll_once(cfg, state, sr, df)
    assert len(df.cases) == 3


def test_seed_ignores_cases_not_from_socradar(cfg):
    df = FakeDFIRe()
    df.cases.append({"id": 1, "case_number": "CASE-001", "external_id": "TICKET-9", "status": "OPEN"})
    df.cases.append({"id": 2, "case_number": "CASE-002", "external_id": None, "status": "OPEN"})
    assert c.seed_from_dfire(c.State(cfg.state_file), df) == 0


def test_dfire_dedup_rule_catches_a_second_connector(cfg, tmp_path):
    sr, df = FakeSOCRadar([alarm(1)]), FakeDFIRe(dedup_on_attribute=True)
    c.poll_once(cfg, c.State(cfg.state_file), sr, df)
    other = c.State(tmp_path / "other-connector.json")  # a second connector with its own state
    c.poll_once(cfg, other, sr, df)
    assert len(df.cases) == 1 and other.data["alarms"]["1"]["result"] == "deduplicated"


def test_limit_leaves_the_rest_for_next_poll(cfg):
    sr, df = FakeSOCRadar([alarm(1), alarm(2), alarm(3)]), FakeDFIRe()
    state = c.State(cfg.state_file)
    assert c.poll_once(cfg, state, sr, df, limit=2) == 2
    assert state.data["last_poll"] is None
    c.poll_once(cfg, state, sr, df)
    assert len(df.cases) == 3
