"""The SOCRadar request: approval window, created window, paging, filters."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import socradar_dfire_connector as c
from conftest import FakeResponse

END = datetime(2026, 3, 1, 12, 0, 0, tzinfo=timezone.utc)


class Session:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def get(self, url, params, timeout):
        self.calls.append(dict((k, v) for k, v in params if k not in ("status", "alarm_ids")) |
                          {"status": [v for k, v in params if k == "status"],
                           "alarm_ids": [v for k, v in params if k == "alarm_ids"]})
        return FakeResponse(200, {"is_success": True, "response_code": 200, "data": self.pages[len(self.calls) - 1]})


def client(cfg, pages):
    sr = c.SOCRadarClient(cfg)
    sr.session = Session(pages)
    return sr


def page(ids, total_pages):
    return {"alarms": [{"alarm_id": i, "alarm_risk_level": "HIGH"} for i in ids], "total_pages": total_pages}


def test_approved_window_uses_approval_bounds(cfg):
    sr = client(cfg, [page([1], 1)])
    list(sr.incidents(END - timedelta(hours=1), END))
    call = sr.session.calls[0]
    assert call["approved_at_start"] == "2026-03-01T11:00:00Z"
    assert call["approved_at_end"] == "2026-03-01T12:00:00Z"
    assert "start_date" not in call and call["status"] == ["OPEN"]
    assert call["include_total_records"] == "true"


def test_approved_window_is_clamped_to_30_days(cfg):
    sr = client(cfg, [page([], 0)])
    list(sr.incidents(END - timedelta(days=90), END))
    start = datetime.strptime(sr.session.calls[0]["approved_at_start"], "%Y-%m-%dT%H:%M:%SZ")
    assert END.replace(tzinfo=None) - start < timedelta(days=30)


def test_created_window_uses_epoch(cfg):
    cfg.window = "created"
    sr = client(cfg, [page([1], 1)])
    list(sr.incidents(END - timedelta(hours=1), END))
    call = sr.session.calls[0]
    assert call["end_date"] == int(END.timestamp()) and "approved_at_start" not in call


def test_reads_every_page(cfg):
    sr = client(cfg, [page(range(1, 101), 3), page(range(101, 201), 3), page([201], 3)])
    assert len(list(sr.incidents(END - timedelta(hours=1), END))) == 201
    assert [call["page"] for call in sr.session.calls] == [1, 2, 3]


def test_several_severities_are_filtered_here(cfg):
    cfg.severities = ["CRITICAL", "HIGH"]
    data = {"alarms": [{"alarm_id": 1, "alarm_risk_level": "HIGH"}, {"alarm_id": 2, "alarm_risk_level": "LOW"}],
            "total_pages": 1}
    sr = client(cfg, [data])
    assert [a["alarm_id"] for a in sr.incidents(END - timedelta(hours=1), END)] == [1]
    assert "severities" not in sr.session.calls[0]


def test_alarm_ids_skip_window_and_filters(cfg):
    sr = client(cfg, [page([5], 1)])
    list(sr.incidents(alarm_ids=[5]))
    call = sr.session.calls[0]
    assert call["alarm_ids"] == [5] and call["status"] == [] and "approved_at_start" not in call
