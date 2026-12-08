"""Shared fixtures. All data here is synthetic; no test talks to SOCRadar or DFIRe."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import socradar_dfire_connector as c  # noqa: E402


@pytest.fixture
def cfg(monkeypatch, tmp_path):
    for key in list(__import__("os").environ):
        if key.startswith(("SOCRADAR_", "DFIRE_", "CONNECTOR_")):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("SOCRADAR_API_KEY", "test-key")
    monkeypatch.setenv("SOCRADAR_COMPANY_ID", "1")
    monkeypatch.setenv("DFIRE_URL", "https://dfire.test")
    monkeypatch.setenv("DFIRE_API_KEY", "test-key")
    monkeypatch.setenv("DFIRE_PUSH_INDICATORS", "true")
    monkeypatch.setenv("CONNECTOR_STATE_FILE", str(tmp_path / "state.json"))
    return c.Config()


def alarm(alarm_id: int, main: str = "Brand Protection", sub: str = "Impersonating Domain",
          content: dict[str, Any] | None = None, risk: str = "HIGH") -> dict[str, Any]:
    return {
        "alarm_id": alarm_id,
        "notification_id": alarm_id * 10,
        "alarm_asset": "example.com",
        "alarm_risk_level": risk,
        "alarm_text": "Synthetic alarm for tests.",
        "date": "2026-01-02T03:04:05",
        "alarm_type_details": {"alarm_main_type": main, "alarm_sub_type": sub,
                               "alarm_generic_title": sub},
        "content": content if content is not None else {"phishing_domain": "examp1e-login.test",
                                                        "ip_address": "203.0.113.7"},
    }


class FakeResponse:
    def __init__(self, status: int, body: Any, headers: dict[str, str] | None = None) -> None:
        self.status_code = status
        self._body = body
        self.headers = headers or {}
        self.text = str(body)

    def json(self) -> Any:
        return self._body

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


class FakeSOCRadar:
    """Returns the same alarm list for every window; records the windows asked for."""

    def __init__(self, alarms: list[dict[str, Any]]) -> None:
        self.alarms = alarms
        self.windows: list[tuple[Any, Any]] = []
        self.status_calls: list[tuple[list[int], str | None, str]] = []

    def incidents(self, start=None, end=None, alarm_ids=None):
        self.windows.append((start, end))
        rows = [a for a in self.alarms if not alarm_ids or a["alarm_id"] in alarm_ids]
        yield from rows

    def set_status(self, alarm_ids, status, comment):
        self.status_calls.append((alarm_ids, status, comment))
        return True, "ok"


class FakeDFIRe:
    """In-memory DFIRe: cases with external_id, optional dedup on socradar_alarm_id."""

    USER_ID = 7  # the connector's service account

    def __init__(self, dedup_on_attribute: bool = False) -> None:
        self.cases: list[dict[str, Any]] = []
        self.indicators: list[tuple[int, dict[str, Any]]] = []
        self.dedup = dedup_on_attribute
        self.fail_indicators = False

    def create_case(self, payload: dict[str, Any]) -> dict[str, Any]:
        alarm_key = payload["attributes"]["socradar_alarm_id"]
        if self.dedup:
            for case in self.cases:
                if case["status"] == "OPEN" and case["attributes"]["socradar_alarm_id"] == alarm_key:
                    return {"result": "deduplicated", "case_id": case["id"], "case_number": case["case_number"]}
        case_id = len(self.cases) + 1
        self.cases.append({"id": case_id, "case_number": f"CASE-{case_id:03d}", "status": "OPEN",
                           "external_id": payload["external_id"], "attributes": payload["attributes"],
                           "updated_at": "2026-01-01T00:00:00Z", "outcome_verdict_name": None,
                           "created_by": self.USER_ID})
        return {"result": "created", "case_id": case_id, "case_number": f"CASE-{case_id:03d}"}

    def add_indicator(self, case_id: int, indicator: dict[str, Any]) -> bool:
        if self.fail_indicators:
            raise RuntimeError("network down")
        self.indicators.append((case_id, indicator))
        return True

    def _request(self, method: str, path: str, **kwargs: Any) -> FakeResponse:
        assert (method, path) == ("GET", "/api/cases/")
        page = kwargs.get("params", {}).get("page", 1)
        rows = self.cases[(page - 1) * 2: page * 2]  # two per page, to exercise paging
        more = page * 2 < len(self.cases)
        return FakeResponse(200, {"results": rows, "next": "more" if more else None})

    def my_user_id(self) -> int:
        return self.USER_ID

    def case_detail(self, case_id: int) -> dict[str, Any]:
        return next(case for case in self.cases if case["id"] == case_id)

    def changed_cases(self, since):
        for case in self.cases:
            yield case

    def created_for(self, alarm_id: int) -> int:
        return sum(1 for case in self.cases if case["external_id"] == f"SOCRADAR-{alarm_id}")
