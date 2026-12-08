#!/usr/bin/env python3
"""SOCRadar -> DFIRe connector.

Polls the SOCRadar Incident API v4 for the alarms of one company and opens a DFIRe case for
each new alarm through the DFIRe REST API, with the alarm's indicators. Optionally mirrors
case close / reopen in DFIRe back onto the SOCRadar alarm status.

Usage:
    python socradar_dfire_connector.py --once            # one poll, then exit
    python socradar_dfire_connector.py                   # poll forever
    python socradar_dfire_connector.py --once --dry-run  # print payloads only

Configuration comes from environment variables (see .env.example).
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

import requests

__version__ = "1.0.0"

log = logging.getLogger("socradar-dfire")

USER_AGENT = f"socradar-dfire-connector/{__version__}"

# SOCRadar risk level -> DFIRe severity (DFIRe: critical, high, medium, low, info).
SEVERITY_MAP = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "info"}

# Playbook for alarms no keyword below matches: a default playbook of every DFIRe install.
DEFAULT_CASE_TYPE = "General Cyber Incident Under Investigation"

# SOCRadar alarm type keyword -> DFIRe playbook (GET /api/case-types/), by name so that it does not
# depend on database IDs. The names are default playbooks of DFIRe 1.19 / 1.20. First match wins.
DEFAULT_CASE_TYPE_MAP = {
    "phishing": "Phishing and Social Engineering Campaign",
    "impersonat": "Phishing and Social Engineering Campaign",
    "ransomware": "Ransomware Attack Incident",
    "malware": "Malware Infection Incident",
    "botnet": "Malware Infection Incident",
    "stealer": "Malware Infection Incident",
    "vulnerab": "Critical Vulnerability Response",
    "cve": "Critical Vulnerability Response",
    "supply chain": "Third Party and Supply Chain Incident",
    "third party": "Third Party and Supply Chain Incident",
    "leak": "Accidental Data Leak",
    "ddos": "Distributed Denial of Service Attack",
    "fraud": "Financial Fraud Incident",
    "card": "Financial Fraud Incident",
    "cloud": "Cloud Security Incident",
    "bucket": "Cloud Security Incident",
}

# DFIRe outcome verdict (GET /api/outcome-verdicts/) -> SOCRadar alarm status for a closed case.
# A verdict not listed, or no verdict, closes the alarm as RESOLVED.
DEFAULT_VERDICT_STATUS_MAP = {
    "true positive": "RESOLVED", "false positive": "FALSE_POSITIVE", "benign positive": "NOT_APPLICABLE",
    "indeterminate": "RESOLVED", "autoclosed": "RESOLVED", "duplicate": "DUPLICATE",
}

# Keys of SOCRadar `content` that may hold secrets and must never leave SOCRadar. Matched on the
# key name at every level of the content (case-insensitive): exact names, then name fragments.
SENSITIVE_CONTENT_KEYS = {"credential_details", "source_full_content", "log_content_link", "cvv", "cvc", "cvv2",
                          "pin", "card_expiry", "card_expiration", "exp_date"}
SENSITIVE_KEY_PARTS = ("password", "passwd", "secret", "token", "cookie", "session", "api_key", "apikey",
                       "private_key", "credential")
# Card numbers are kept only as their last four digits.
CARD_KEYS = {"card_number", "cardnumber", "card_no", "pan", "credit_card", "card"}


# --------------------------------------------------------------------------- config
class Config:
    def __init__(self) -> None:
        env = os.environ.get
        self.socradar_base = env("SOCRADAR_BASE_URL", "https://platform.socradar.com/api").rstrip("/")
        self.socradar_key = env("SOCRADAR_API_KEY", "")
        self.company_id = env("SOCRADAR_COMPANY_ID", "")
        self.statuses = [s for s in env("SOCRADAR_STATUSES", "OPEN").split(",") if s]
        self.severities = [s for s in env("SOCRADAR_SEVERITIES", "").split(",") if s]
        self.lookback_days = int(env("SOCRADAR_LOOKBACK_DAYS", "1"))
        # Which time the poll window is on. "approved" (default): when the alarm was approved, so an
        # alarm approved hours after it was created is still picked up; unapproved alarms are left
        # out. "created": the alarm's own date (start_date/end_date).
        self.window = env("SOCRADAR_WINDOW", "approved").lower()
        if self.window not in ("approved", "created"):
            sys.exit("SOCRADAR_WINDOW must be approved or created")
        # Each poll starts this long before the previous one ended. Repeats are dropped by the state.
        self.overlap_minutes = int(env("SOCRADAR_OVERLAP_MINUTES", "60"))

        self.dfire_url = env("DFIRE_URL", "").rstrip("/")
        self.dfire_key = env("DFIRE_API_KEY", "")
        self.dfire_verify_tls = env("DFIRE_VERIFY_TLS", "true").lower() != "false"
        self.case_mode = env("DFIRE_CASE_MODE", "investigation")  # or "incident"
        if self.case_mode not in ("investigation", "incident"):
            sys.exit("DFIRE_CASE_MODE must be investigation or incident")
        # Playbook, required by DFIRe: a name or an ID from GET /api/case-types/. Names are turned
        # into IDs at start (resolve_case_types); until then the values below may be names.
        self.case_type: int | str = _name_or_id(env("DFIRE_CASE_TYPE")) or DEFAULT_CASE_TYPE
        # Optional JSON {"<keyword in SOCRadar main/sub type>": "<playbook name or id>"}.
        raw_map = json.loads(env("DFIRE_CASE_TYPE_MAP") or "{}") or DEFAULT_CASE_TYPE_MAP
        self.case_type_map: dict[str, int | str] = {k: _name_or_id(str(v)) for k, v in raw_map.items()}
        self.lead_investigator = _int_or_none(env("DFIRE_LEAD_INVESTIGATOR"))  # user ID
        self.asset_item_type = _int_or_none(env("DFIRE_ASSET_ITEM_TYPE"))  # item type ID for the alarm asset
        self.push_indicators = env("DFIRE_PUSH_INDICATORS", "true").lower() == "true"
        self.default_tlp = env("DFIRE_DEFAULT_TLP", "amber")
        self.tags = [t for t in env("DFIRE_TAGS", "socradar").split(",") if t]

        # DFIRe -> SOCRadar: when a case closes, close its alarm(s); when it reopens, reopen them.
        # Off by default: with it off the connector only logs what it would change.
        self.writeback = env("SOCRADAR_WRITEBACK", "false").lower() == "true"
        self.verdict_status_map = {k.lower(): v for k, v in
                                   (json.loads(env("DFIRE_VERDICT_STATUS_MAP") or "{}") or DEFAULT_VERDICT_STATUS_MAP).items()}

        # DFIRe user IDs whose SOCRADAR-<id> cases are trusted at start, besides the connector's own
        # account (e.g. a previous service account). Cases of other users are ignored.
        self.trusted_user_ids = {int(x) for x in env("DFIRE_TRUSTED_USER_IDS", "").split(",") if x.strip().isdigit()}

        self.state_file = Path(env("CONNECTOR_STATE_FILE", "state/socradar_dfire_state.json"))
        self.poll_seconds = int(env("CONNECTOR_POLL_SECONDS", "300"))

    def validate(self, dry_run: bool) -> None:
        missing = [n for n, v in (("SOCRADAR_API_KEY", self.socradar_key), ("SOCRADAR_COMPANY_ID", self.company_id)) if not v]
        if not dry_run:
            missing += [n for n, v in (("DFIRE_URL", self.dfire_url), ("DFIRE_API_KEY", self.dfire_key)) if not v]
        if missing:
            sys.exit(f"Missing environment variables: {', '.join(missing)}")


def _int_or_none(value: str | None) -> int | None:
    return int(value) if value and value.strip() else None


def _name_or_id(value: str | None) -> int | str | None:
    """A playbook given as an ID ("6") or a name ("Ransomware Attack Incident")."""
    if not value or not value.strip():
        return None
    value = value.strip()
    return int(value) if value.isdigit() else value


def resolve_case_types(cfg: Config, playbooks: dict[int, str]) -> None:
    """Turn playbook names in the config into IDs, using DFIRe's list {id: name}.

    The default playbook must exist: without it no case can be opened, so the connector stops with
    the list of playbooks to choose from. A keyword whose playbook is missing falls back to the
    default playbook, with a warning.
    """
    by_name = {name.strip().lower(): pid for pid, name in playbooks.items()}

    def lookup(value: int | str) -> int | None:
        if isinstance(value, int):
            return value if value in playbooks else None
        return by_name.get(value.strip().lower())

    default = lookup(cfg.case_type)
    if default is None:
        choices = ", ".join(f"{pid} = {name}" for pid, name in sorted(playbooks.items()))
        sys.exit(f"DFIRE_CASE_TYPE {cfg.case_type!r} is not a playbook in this DFIRe. "
                 f"Set it to one of: {choices}")
    cfg.case_type = default
    resolved: dict[str, int | str] = {}
    for keyword, value in cfg.case_type_map.items():
        pid = lookup(value)
        if pid is None:
            log.warning("playbook %r (keyword %r) not found in DFIRe; those alarms use playbook %s",
                        value, keyword, default)
            pid = default
        resolved[keyword] = pid
    cfg.case_type_map = resolved


# --------------------------------------------------------------------------- state
class State:
    """alarm_id -> what happened to it in DFIRe. Keeps the connector idempotent across restarts."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.data: dict[str, Any] = {"alarms": {}, "last_poll": None}
        if path.exists():
            self.data = json.loads(path.read_text())

    def seen(self, alarm_id: int) -> bool:
        return str(alarm_id) in self.data["alarms"]

    def record(self, alarm_id: int, result: dict[str, Any]) -> None:
        self.data["alarms"][str(alarm_id)] = {**result, "at": _now_iso()}
        self.save()

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2))
        tmp.replace(self.path)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _iso_z(dt: datetime) -> str:
    """UTC, whole seconds, `Z` suffix: the form the SOCRadar approval filters document."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- SOCRadar
class SOCRadarClient:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.session = requests.Session()
        self.session.headers.update({"API-Key": cfg.socradar_key, "Accept": "application/json",
                                     "User-Agent": USER_AGENT})

    def incidents(self, start: datetime | None = None, end: datetime | None = None,
                  alarm_ids: list[int] | None = None) -> Iterator[dict[str, Any]]:
        """Alarms in a date window (with the configured status/severity filters), or the given alarm IDs."""
        url = f"{self.cfg.socradar_base}/company/{self.cfg.company_id}/incidents/v4"
        page = 1
        while True:
            # include_total_records turns `data` into {alarms, total_pages, total_records}, so the
            # loop knows where the end is instead of stopping at the first page under 100 rows.
            params: list[tuple[str, Any]] = [("page", page), ("limit", 100), ("include_alarm_details", "true"),
                                             ("include_total_records", "true")]
            if alarm_ids:
                params += [("alarm_ids", i) for i in alarm_ids]
            elif self.cfg.window == "approved":
                # The API takes at most 30 days between the two bounds.
                start = max(start, end - timedelta(days=30) + timedelta(minutes=1))
                params += [("approved_at_start", _iso_z(start)), ("approved_at_end", _iso_z(end))]
            else:
                params += [("start_date", int(start.timestamp())), ("end_date", int(end.timestamp()))]
            if not alarm_ids:
                params += [("status", s) for s in self.cfg.statuses]
                if len(self.cfg.severities) == 1:  # the API takes a single value
                    params.append(("severities", self.cfg.severities[0]))
            resp = self.session.get(url, params=params, timeout=60)
            resp.raise_for_status()
            body = resp.json()
            # SOCRadar reports input errors as HTTP 200 with response_code != 200.
            if not body.get("is_success", True) or body.get("response_code", 200) != 200:
                raise RuntimeError(f"SOCRadar error: {body.get('message')}")
            data = body.get("data") or []
            rows = data.get("alarms") or [] if isinstance(data, dict) else data
            total_pages = data.get("total_pages") if isinstance(data, dict) else None
            for row in rows:
                if not alarm_ids and len(self.cfg.severities) > 1 and row.get("alarm_risk_level") not in self.cfg.severities:
                    continue
                yield row
            if not rows or (page >= total_pages if total_pages is not None else len(rows) < 100):
                return
            page += 1

    def set_status(self, alarm_ids: list[int], status: str | None, comment: str) -> tuple[bool, str]:
        """Close alarms with `status`, or reopen them (status None -> alarms/status/revert)."""
        base = f"{self.cfg.socradar_base}/company/{self.cfg.company_id}/alarms/status"
        body: dict[str, Any] = {"alarm_ids": alarm_ids, "comments": comment}
        if status:
            body["status"] = status
        resp = self.session.post(f"{base}/change" if status else f"{base}/revert", json=body, timeout=60)
        resp.raise_for_status()
        data = resp.json()
        message = str(data.get("message") or data.get("error") or "")
        ok = bool(data.get("is_success")) and data.get("response_code", 200) == 200
        # Already in that status means there is nothing left to do.
        return ok or "already in" in message.lower(), message


# --------------------------------------------------------------------------- DFIRe
class DFIReError(RuntimeError):
    pass


class DFIReClient:
    MAX_RETRIES = 6

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.session = requests.Session()
        self.session.verify = cfg.dfire_verify_tls
        self.session.headers.update({
            "Authorization": f"Bearer {cfg.dfire_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        })

    def _request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        # DFIRe runs at most 16 API-key requests at once and answers 429 + Retry-After beyond that.
        # A refused request changes nothing, so it is safe to resend.
        for attempt in range(self.MAX_RETRIES):
            resp = self.session.request(method, f"{self.cfg.dfire_url}{path}", timeout=60, **kwargs)
            if resp.status_code != 429:
                return resp
            retry_after = resp.headers.get("Retry-After", "10")
            wait = min(int(retry_after), 300) if retry_after.isdigit() else 10
            log.warning("DFIRe busy (429), retry %d in %ss", attempt + 1, wait)
            time.sleep(wait)
        raise DFIReError(f"{method} {path}: still 429 after {self.MAX_RETRIES} attempts")

    def create_case(self, payload: dict[str, Any]) -> dict[str, Any]:
        resp = self._request("POST", "/api/cases/", json=payload)
        if resp.status_code == 201:
            case = resp.json()
            return {"result": "created", "case_id": case.get("id"), "case_number": case.get("case_number")}
        if resp.status_code == 200:
            body = resp.json()
            # Not created: a drop rule refused it, or deduplication added it to an open case.
            if body.get("dropped"):
                return {"result": "dropped", "drop_rule": body.get("drop_rule")}
            if body.get("deduplicated"):
                return {"result": "deduplicated", "case_id": body.get("case_id"),
                        "case_number": body.get("case_number"), "duplicate_id": body.get("duplicate_id")}
        raise DFIReError(f"POST /api/cases/ -> {resp.status_code}: {resp.text[:500]}")

    def add_indicator(self, case_id: int, indicator: dict[str, Any]) -> bool:
        # AddIndicatorToCaseRequest. A value already in the registry is linked, not duplicated.
        resp = self._request("POST", f"/api/cases/{case_id}/indicators/", json=indicator)
        if resp.status_code not in (200, 201):
            log.warning("indicator %s not added: %s %s", indicator.get("value"), resp.status_code, resp.text[:300])
            return False
        return True

    def changed_cases(self, since: datetime) -> Iterator[dict[str, Any]]:
        """Cases updated after `since` (CaseList rows).

        Uses the list filter `updated:after`. The list ignores `ordering=updated_at`, so every page
        is read and each row is checked again here.
        """
        # Whole seconds, rounded down: a case changed in the same second is seen again, never missed.
        after = since.astimezone(timezone.utc).replace(microsecond=0).isoformat()
        page = 1
        while True:
            resp = self._request("GET", "/api/cases/", params={"f": f"and:updated:after:{after}",
                                                                "page_size": 100, "page": page})
            if resp.status_code != 200:
                raise DFIReError(f"GET /api/cases/ -> {resp.status_code}: {resp.text[:300]}")
            body = resp.json()
            for row in body.get("results", []):
                updated = row.get("updated_at")
                if updated and datetime.fromisoformat(updated.replace("Z", "+00:00")) > since:
                    yield row
            if not body.get("next"):
                return
            page += 1

    def my_user_id(self) -> int:
        """The DFIRe user the API key belongs to."""
        resp = self._request("GET", "/api/my-profile/")
        if resp.status_code != 200 or "user_id" not in resp.json():
            raise DFIReError(f"GET /api/my-profile/ -> {resp.status_code}: {resp.text[:300]}")
        return int(resp.json()["user_id"])

    def case_detail(self, case_id: int) -> dict[str, Any]:
        resp = self._request("GET", f"/api/cases/{case_id}/")
        if resp.status_code != 200:
            raise DFIReError(f"GET /api/cases/{case_id}/ -> {resp.status_code}: {resp.text[:300]}")
        return resp.json()

    def case_types(self) -> dict[int, str]:
        """Playbooks of this installation, {id: name}."""
        resp = self._request("GET", "/api/case-types/", params={"page_size": 200})
        if resp.status_code != 200:
            raise DFIReError(f"GET /api/case-types/ -> {resp.status_code}: {resp.text[:300]}")
        body = resp.json()
        rows = body.get("results", []) if isinstance(body, dict) else body
        return {int(r["id"]): str(r.get("name") or "") for r in rows}

    def ping(self) -> None:
        resp = self._request("GET", "/api/cases/", params={"limit": 1})
        if resp.status_code != 200:
            raise DFIReError(f"DFIRe check failed: {resp.status_code} {resp.text[:300]}")


# --------------------------------------------------------------------------- mapping
def alarm_title(alarm: dict[str, Any]) -> str:
    details = alarm.get("alarm_type_details") or {}
    name = details.get("alarm_generic_title") or details.get("alarm_sub_type") or details.get("alarm_main_type") or "Alarm"
    asset = alarm.get("alarm_asset")
    title = f"[SOCRadar] {name}" + (f" - {asset}" if asset else "")
    return title[:200]  # DFIRe maxLength


def case_type_for(alarm: dict[str, Any], cfg: Config) -> int | str:
    """Playbook of the alarm: an ID once resolve_case_types has run (a name in a dry run)."""
    details = alarm.get("alarm_type_details") or {}
    text = " ".join(str(details.get(k) or "") for k in ("alarm_main_type", "alarm_sub_type", "alarm_generic_title")).lower()
    for keyword, playbook in cfg.case_type_map.items():
        if keyword.lower() in text:
            return playbook
    return cfg.case_type


def alarm_description(alarm: dict[str, Any], cfg: Config) -> str:
    details = alarm.get("alarm_type_details") or {}
    parts = [alarm.get("alarm_text") or ""]
    if alarm.get("alarm_response"):
        parts.append(f"Response:\n{alarm['alarm_response']}")
    if details.get("alarm_default_mitigation_plan"):
        parts.append(f"Mitigation plan:\n{details['alarm_default_mitigation_plan']}")
    content = {k: v for k, v in _redact(alarm.get("content") or {}).items() if v not in (None, "", [], {})}
    if content:
        parts.append("Technical details:\n" + "\n".join(f"- {k}: {v}" for k, v in sorted(content.items())))
    parts.append(f"Source: SOCRadar alarm {alarm.get('alarm_id')} (company {cfg.company_id})")
    return "\n\n".join(p for p in parts if p)


def _is_sensitive(key: str) -> bool:
    k = key.lower()
    return k in SENSITIVE_CONTENT_KEYS or any(part in k for part in SENSITIVE_KEY_PARTS)


def _mask_card(value: Any) -> str:
    digits = re.sub(r"\D", "", str(value))
    return f"**** {digits[-4:]}" if len(digits) >= 4 else "****"


def _redact(value: Any) -> Any:
    """Alarm content without secrets, at every level: sensitive keys dropped, card numbers masked."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            key = str(k)
            if _is_sensitive(key):
                continue
            out[k] = _mask_card(v) if key.lower() in CARD_KEYS and v and not isinstance(v, (dict, list)) \
                else _redact(v)
        return out
    if isinstance(value, list):
        return [_redact(v) for v in value]
    return value


def build_case(alarm: dict[str, Any], cfg: Config) -> dict[str, Any]:
    details = alarm.get("alarm_type_details") or {}
    severity = SEVERITY_MAP.get((alarm.get("alarm_risk_level") or "").upper(), "medium")
    payload: dict[str, Any] = {
        "title": alarm_title(alarm),
        "description": alarm_description(alarm, cfg),
        "case_type": case_type_for(alarm, cfg),
        "case_mode": cfg.case_mode,
        "severity": severity,
        "external_id": f"SOCRADAR-{alarm['alarm_id']}",
        "tags": [t[:128] for t in cfg.tags + [details.get("alarm_main_type") or ""] if t][:50],
        # Free-form attributes; DFIRe stores them as sent. Deduplication can match on them
        # (Settings -> Automation -> Deduplication, attribute key socradar_alarm_id).
        "attributes": {
            "socradar_alarm_id": str(alarm["alarm_id"]),
            "socradar_notification_id": str(alarm.get("notification_id") or ""),
            "socradar_main_type": details.get("alarm_main_type") or "",
            "socradar_sub_type": details.get("alarm_sub_type") or "",
            "socradar_asset": alarm.get("alarm_asset") or "",
            "socradar_risk_level": alarm.get("alarm_risk_level") or "",
        },
        "timeline_events": [{
            "subject": f"SOCRadar alarm {alarm['alarm_id']} raised",
            "event_datetime": _to_iso(alarm.get("date")) or _now_iso(),
        }],
    }
    if cfg.lead_investigator is not None:
        payload["lead_investigator"] = cfg.lead_investigator
    if cfg.asset_item_type is not None and alarm.get("alarm_asset"):
        payload["items"] = [{
            "item_type": cfg.asset_item_type,
            "name": alarm["alarm_asset"],
            "category": "asset",
            "external_reference": alarm["alarm_asset"],
        }]
    return payload


IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)
URL = re.compile(r"\bhttps?://[^\s'\"<>,\]\[{}]+", re.I)
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
EXTRACT = {
    "ipv4-addr": lambda s: IPV4.findall(s),
    "domain-name": lambda s: [d.lower() for d in DOMAIN.findall(s)],
    "url": lambda s: URL.findall(s),
    "software": lambda s: [c.upper() for c in CVE.findall(s)],  # DFIRe keeps CVEs as "software"
}

# Which `content` field of which alarm type is an indicator, and how much it says about it.
# (keyword of the alarm sub/main type, content key, STIX type, classification)
# "suspicious" = attacker-side infrastructure SOCRadar found (lookalike domain, fake profile,
# rogue app, leak site). "unknown" = context the analyst should judge (CVEs, leak locations,
# addresses SOCRadar only reports as compromised). The customer's own assets are never sent
# as indicators: they are victims, and a published indicator would put them in TAXII/MISP feeds.
IOC_RULES: list[tuple[str, str, str, str]] = [
    ("impersonating domain", "phishing_domain", "domain-name", "suspicious"),
    # The hosting IP of a lookalike domain is often shared or a CDN: context, not a verdict.
    ("impersonating domain", "ip_address", "ipv4-addr", "unknown"),
    ("phishing domain", "phishing_domain", "domain-name", "suspicious"),
    ("social media", "profile_url", "url", "suspicious"),
    ("mobile app risk", "url", "url", "suspicious"),
    ("dark web suspicious content", "source_link", "url", "suspicious"),
    # Supply-chain "Security Incidents" content_link points to news posts about the incident: not an indicator.
    ("code repository", "repository_url", "url", "unknown"),
    ("vulnerability", "issued_cves", "software", "unknown"),
    ("", "compromised_ips", "ipv4-addr", "unknown"),
    ("", "compromised_domains", "domain-name", "unknown"),
]
# Links into SOCRadar itself are references, not indicators.
NOT_AN_INDICATOR = re.compile(r"(^|\.)socradar\.(com|io)(/|$)", re.I)


def extract_indicators(alarm: dict[str, Any], cfg: Config) -> list[dict[str, Any]]:
    """Indicators from the alarm's `content`, by alarm type (see IOC_RULES)."""
    content = alarm.get("content") or {}
    details = alarm.get("alarm_type_details") or {}
    alarm_type = f"{details.get('alarm_main_type') or ''} / {details.get('alarm_sub_type') or ''}".lower()
    found: dict[tuple[str, str], tuple[str, str]] = {}  # (type, value) -> (classification, field)
    for keyword, key, stix_type, classification in IOC_RULES:
        if keyword not in alarm_type or not content.get(key):
            continue
        for value in EXTRACT[stix_type](str(content[key])):
            host = value.split("://", 1)[-1]
            if NOT_AN_INDICATOR.search(host.split("/", 1)[0]):
                continue
            found.setdefault((stix_type, value), (classification, key))
    return [{
        "value": value,
        "stix_type": stix_type,
        "classification": classification,
        "tlp": cfg.default_tlp,
        "tags": cfg.tags,
        "context": f"SOCRadar alarm {alarm['alarm_id']}, field {key}",
        "source": "imported",
        "source_reference": f"SOCRadar alarm {alarm['alarm_id']}",
        # A URL of twitter.com or play.google.com must not turn the platform's domain into an indicator.
        "decompose": False,
    } for (stix_type, value), (classification, key) in found.items()]


def _to_iso(value: Any) -> str | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- loop
def poll_once(cfg: Config, state: State, socradar: SOCRadarClient, dfire: DFIReClient | None,
              limit: int | None = None) -> int:
    end = datetime.now(timezone.utc)
    last = state.data.get("last_poll")
    # Overlap the previous window; the state file drops repeats.
    start = (datetime.fromisoformat(last) - timedelta(minutes=cfg.overlap_minutes)) if last \
        else end - timedelta(days=cfg.lookback_days)
    sent = 0
    for alarm in socradar.incidents(start, end):
        alarm_id = alarm.get("alarm_id")
        if alarm_id is None or state.seen(alarm_id):
            continue
        if limit is not None and sent >= limit:
            # Leave last_poll where it was so the rest is picked up next time.
            return sent
        push_alarm(alarm, cfg, state, dfire)
        sent += 1
    if dfire is not None:
        state.data["last_poll"] = end.isoformat()
        state.save()
    return sent


def seed_from_dfire(state: State, dfire: DFIReClient, trusted_user_ids: set[int] | None = None) -> int:
    """Add to the state every alarm the connector already opened a case for (external_id SOCRADAR-<id>).

    Guards against duplicates when the state file is lost, reset or older than DFIRe's data. Only
    cases created by the connector's own DFIRe account (or `trusted_user_ids`) count: anyone can type
    SOCRADAR-<id> into a case, and such a case must neither hide the alarm nor, with write-back on,
    let its closing change the alarm in SOCRadar. Returns how many alarms were added.
    """
    trusted = {dfire.my_user_id()} | (trusted_user_ids or set())
    foreign = set(state.data.setdefault("foreign_cases", []))
    added, page = 0, 1
    while True:
        resp = dfire._request("GET", "/api/cases/", params={"page_size": 100, "page": page})
        if resp.status_code != 200:
            raise DFIReError(f"GET /api/cases/ -> {resp.status_code}: {resp.text[:300]}")
        body = resp.json()
        for row in body.get("results", []):
            ext = row.get("external_id") or ""
            if not (ext.startswith("SOCRADAR-") and ext[9:].isdigit()) or state.seen(int(ext[9:])) \
                    or row["id"] in foreign:
                continue
            detail = dfire.case_detail(row["id"])
            attrs = detail.get("attributes") or {}
            if detail.get("created_by") not in trusted or str(attrs.get("socradar_alarm_id")) != ext[9:]:
                log.warning("case %s carries %s but was not opened by the connector; ignored",
                            row.get("case_number"), ext)
                foreign.add(row["id"])
                continue
            state.data["alarms"][ext[9:]] = {"result": "existing", "case_id": row["id"],
                                              "case_number": row.get("case_number"), "at": _now_iso()}
            added += 1
        if not body.get("next"):
            break
        page += 1
    state.data["foreign_cases"] = sorted(foreign)
    state.save()
    return added


def push_alarm(alarm: dict[str, Any], cfg: Config, state: State, dfire: DFIReClient | None) -> None:
    """Open the DFIRe case of one alarm (or print it when dfire is None) and remember the result."""
    alarm_id = alarm["alarm_id"]
    payload = build_case(alarm, cfg)
    indicators = extract_indicators(alarm, cfg) if cfg.push_indicators else []
    if dfire is None:
        print(json.dumps({"case": payload, "indicators": indicators}, indent=2, ensure_ascii=False))
        return
    result = dfire.create_case(payload)
    # Record the case before anything else can fail, so a retry never opens a second case.
    state.record(alarm_id, result)
    if result["result"] == "created" and result.get("case_id"):
        added = sum(dfire.add_indicator(result["case_id"], ind) for ind in indicators)
        result["indicators"] = added
        state.record(alarm_id, result)
    log.info("alarm %s -> %s %s%s", alarm_id, result["result"],
             result.get("case_number") or result.get("drop_rule") or "",
             f" ({result['indicators']} indicator(s))" if result.get("indicators") else "")


# Pending changes already logged while write-back is off, (case id, updated_at): each is logged once
# per run instead of on every pass.
_logged_pending: set[tuple[int, str]] = set()


def sync_back(cfg: Config, state: State, socradar: SOCRadarClient, dfire: DFIReClient) -> int:
    """DFIRe -> SOCRadar: mirror case close / reopen onto the case's alarm(s). Returns alarms changed."""
    now = datetime.now(timezone.utc)
    since_raw = state.data.get("writeback_since")
    since = datetime.fromisoformat(since_raw) if since_raw else now - timedelta(days=cfg.lookback_days)
    # One case can carry several alarms: the alarm that opened it plus the ones deduplicated into it.
    alarms_by_case: dict[int, list[int]] = {}
    for alarm_id, entry in state.data["alarms"].items():
        if entry.get("case_id") and entry.get("result") in ("created", "deduplicated", "existing"):
            alarms_by_case.setdefault(int(entry["case_id"]), []).append(int(alarm_id))
    changed = 0
    # Cases whose change could not be applied (write-back off, or SOCRadar refused). The cursor
    # stops just before the oldest of them, so they are looked at again on the next pass.
    unapplied: list[datetime] = []
    for case in dfire.changed_cases(since):
        alarm_ids = alarms_by_case.get(int(case["id"]))
        if not alarm_ids:
            continue  # not a case the connector opened
        closed = case.get("status") in ("CLOSED", "ARCHIVED")
        verdict = (case.get("outcome_verdict_name") or "").strip()
        target = cfg.verdict_status_map.get(verdict.lower(), "RESOLVED") if closed else None
        # An open case only reopens alarms the connector itself closed (synced_status set);
        # alarms nobody synced have synced_status None and are left alone.
        todo = [a for a in alarm_ids if state.data["alarms"][str(a)].get("synced_status") != target]
        if not todo:
            continue
        comment = (f"Closed in DFIRe {case.get('case_number')}" + (f" (verdict: {verdict})" if verdict else "")
                   if closed else f"Reopened in DFIRe {case.get('case_number')}")
        action = target or "OPEN (revert)"
        updated = datetime.fromisoformat(case["updated_at"].replace("Z", "+00:00"))
        if not cfg.writeback:
            key = (int(case["id"]), case["updated_at"])
            if key not in _logged_pending:
                _logged_pending.add(key)
                log.info("[writeback off] would set alarm(s) %s to %s: %s", todo, action, comment)
            unapplied.append(updated)
            continue
        ok, message = socradar.set_status(todo, target, comment)
        if not ok:
            log.error("SOCRadar refused %s for alarm(s) %s: %s", action, todo, message)
            unapplied.append(updated)
            continue
        if "already in" in message.lower():
            # SOCRadar uses one message for "already in that status" and "does not exist".
            log.warning("SOCRadar: alarm(s) %s do not exist or are already %s; marked as synced", todo, action)
        for a in todo:
            state.data["alarms"][str(a)]["synced_status"] = target
        state.save()
        changed += len(todo)
        log.info("alarm(s) %s -> %s (%s)", todo, action, case.get("case_number"))
    next_since = min(unapplied) - timedelta(microseconds=1) if unapplied else now
    state.data["writeback_since"] = next_since.isoformat()
    state.save()
    return changed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--once", action="store_true", help="poll once and exit")
    parser.add_argument("--dry-run", action="store_true", help="print DFIRe payloads, send nothing, keep no state")
    parser.add_argument("--limit", type=int, help="send at most N alarms per poll (for testing)")
    parser.add_argument("--alarm-ids", help="push these alarms (comma-separated IDs) and exit; skips ones already sent")
    parser.add_argument("--no-writeback-check", action="store_true", help="skip the DFIRe -> SOCRadar status pass")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    cfg = Config()
    cfg.validate(args.dry_run)
    state = State(cfg.state_file)
    socradar = SOCRadarClient(cfg)
    dfire = None if args.dry_run else DFIReClient(cfg)
    if dfire:
        dfire.ping()
        resolve_case_types(cfg, dfire.case_types())
        n = seed_from_dfire(state, dfire, cfg.trusted_user_ids)
        if n:
            log.info("state: %d alarm(s) already had a DFIRe case, added from DFIRe", n)

    if args.alarm_ids:
        ids = [int(x) for x in args.alarm_ids.split(",") if x.strip()]
        for alarm in socradar.incidents(alarm_ids=ids):
            if not state.seen(alarm["alarm_id"]):
                push_alarm(alarm, cfg, state, dfire)
        return

    while True:
        try:
            n = poll_once(cfg, state, socradar, dfire, args.limit)
            log.info("poll done, %d alarm(s) handled", n)
            if dfire and not args.no_writeback_check:
                m = sync_back(cfg, state, socradar, dfire)
                if m:
                    log.info("writeback done, %d alarm(s) changed in SOCRadar", m)
        except (requests.RequestException, RuntimeError) as exc:
            log.error("poll failed: %s", exc)
            if args.once:
                sys.exit(1)
        if args.once:
            return
        time.sleep(cfg.poll_seconds)


if __name__ == "__main__":
    main()
