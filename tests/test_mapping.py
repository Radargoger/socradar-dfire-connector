from __future__ import annotations

import pytest

import socradar_dfire_connector as c
from conftest import alarm

PLAYBOOKS = {
    1: "Accidental Data Leak", 3: "Critical Vulnerability Response",
    6: "General Cyber Incident Under Investigation", 11: "Phishing and Social Engineering Campaign",
}


def test_case_payload(cfg):
    a = alarm(42, content={"phishing_domain": "examp1e-login.test", "credential_details": "user:secret",
                           "password": "secret"})
    c.resolve_case_types(cfg, PLAYBOOKS)
    case = c.build_case(a, cfg)
    assert case["title"] == "[SOCRadar] Impersonating Domain - example.com"
    assert case["external_id"] == "SOCRADAR-42"
    assert case["attributes"]["socradar_alarm_id"] == "42"
    assert case["severity"] == "high"
    assert case["case_type"] == 11  # "impersonat" -> phishing playbook, by name
    assert "secret" not in case["description"]
    assert case["timeline_events"][0]["event_datetime"] == "2026-01-02T03:04:05+00:00"


def test_title_is_cut_to_200(cfg):
    a = alarm(1)
    a["alarm_asset"] = "x" * 500
    assert len(c.build_case(a, cfg)["title"]) == 200


def test_resolve_case_types_by_name_and_id(cfg):
    cfg.case_type_map = {"leak": "accidental data leak", "cve": 3, "ransom": "Not In This DFIRe"}
    c.resolve_case_types(cfg, PLAYBOOKS)
    assert cfg.case_type == 6
    assert cfg.case_type_map == {"leak": 1, "cve": 3, "ransom": 6}  # missing -> default


def test_missing_default_playbook_stops_with_choices(cfg):
    cfg.case_type = "Renamed Playbook"
    with pytest.raises(SystemExit) as exc:
        c.resolve_case_types(cfg, PLAYBOOKS)
    assert "6 = General Cyber Incident Under Investigation" in str(exc.value)


def test_indicators_by_alarm_type(cfg):
    inds = c.extract_indicators(alarm(7), cfg)
    got = {(i["stix_type"], i["value"], i["classification"]) for i in inds}
    assert got == {("domain-name", "examp1e-login.test", "suspicious"), ("ipv4-addr", "203.0.113.7", "unknown")}
    assert all(i["decompose"] is False and i["source"] == "imported" for i in inds)


def test_links_into_socradar_are_not_indicators(cfg):
    a = alarm(8, main="Dark Web", sub="Dark Web Suspicious Content",
              content={"source_link": "https://platform.socradar.com/x https://leak.example.test/post/1"})
    assert [i["value"] for i in c.extract_indicators(a, cfg)] == ["https://leak.example.test/post/1"]


def test_cves_become_software(cfg):
    a = alarm(9, main="Attack Surface Management", sub="Vulnerability",
              content={"issued_cves": ["cve-2024-12345", "CVE-2023-0001"]})
    assert sorted(i["value"] for i in c.extract_indicators(a, cfg)) == ["CVE-2023-0001", "CVE-2024-12345"]


def test_secrets_and_card_data_never_reach_dfire(cfg):
    a = alarm(10, main="Fraud Protection", sub="Credit Card Leak", content={
        "card_number": "4111 1111 1111 1234", "cvv": "987", "bin": "411111",
        "credential_details": [{"User": "u1", "Password": "hunter2", "URL": "https://x.test"}],
        "nested": {"api_key": "sk-abc", "session_cookie": "c=1", "note": "kept"},
        "items": [{"user_password": "pw-in-list", "domain_expiration_date": "2027-01-01"}],
    })
    text = c.build_case(a, cfg)["description"]
    for secret in ("4111 1111 1111 1234", "987", "hunter2", "sk-abc", "c=1", "pw-in-list"):
        assert secret not in text
    assert "**** 1234" in text and "kept" in text and "2027-01-01" in text
    assert all("4111" not in i["value"] for i in c.extract_indicators(a, cfg))
