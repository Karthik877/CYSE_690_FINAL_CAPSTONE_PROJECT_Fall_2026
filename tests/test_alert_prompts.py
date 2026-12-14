"""Showing opt-in exchanges beside real-time alerts, by source IP and time, without names."""

import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from dashboard.app import create_app
from tests.test_dashboard import ADMIN, INGEST, VIEWER, app_config, event, jsonl
from tests.test_prompts import PROMPT, PROMPT_TOKEN, record

IP = "10.0.0.5"
# Within both retention periods, and off hours in the test config's UTC.
ALERT_TIME = (datetime.now(timezone.utc) - timedelta(days=1)).replace(hour=23, minute=30, second=0, microsecond=0)


@pytest.fixture
def client(tmp_path):
    return create_app(app_config(tmp_path, PROMPT_TOKEN=PROMPT_TOKEN)).test_client()


def at(minutes):
    return (ALERT_TIME + timedelta(minutes=minutes)).isoformat()


def upload(client, *records, ip=IP):
    res = client.post("/api/prompts", json={"records": list(records)}, headers=PROMPT,
                      environ_overrides={"REMOTE_ADDR": ip})
    assert res.status_code == 200


def raise_alert(client, ts=None, provider="openai"):
    client.post("/api/events", data=jsonl(event(ts=ts or ALERT_TIME.isoformat(), src=IP, provider=provider)), headers=INGEST)


def alerts(client):
    return client.get("/api/summary", headers=VIEWER).get_json()["alerts"]


def details(client, alert):
    params = {k: alert[k] or "" for k in ("src_ip", "timestamp", "signal", "provider")}
    return client.get("/api/alerts/prompts", query_string=params, headers=VIEWER)


def test_exchanges_match_by_address_and_time(client):
    raise_alert(client)
    upload(client,
           record(prompt="ten minutes before", captured_at=at(-10)),
           record(prompt="my key is AKIAABCDEFGHIJKLMNOP", site="claude", page_url="", captured_at=at(3)),
           record(prompt="too early", captured_at=at(-61)),
           record(prompt="too late", captured_at=at(6)))
    upload(client, record(prompt="another machine", captured_at=at(-5)), ip="10.0.0.6")

    alert = alerts(client)[0]
    assert alert["signal"] == "off_hours"
    assert alert["prompts"] == {"count": 2, "severity": "HIGH"}

    body = details(client, alert).get_json()
    assert body["total"] == 2 and (body["minutes_before"], body["minutes_after"]) == (60, 5)
    assert [p["prompt"] for p in body["prompts"]] == ["my key is AKIAABCDEFGHIJKLMNOP", "ten minutes before"]
    assert body["prompts"][0]["findings"][0]["kind"] == "aws_key"


def test_alert_without_exchanges_shows_none(client):
    raise_alert(client)
    assert alerts(client)[0]["prompts"] == {"count": 0, "severity": "NONE"}


def test_alert_views_never_include_the_name(client):
    raise_alert(client)
    upload(client, record(user="Jordan Lee", captured_at=at(-10)))
    summary = client.get("/api/summary", headers=VIEWER)
    alert = summary.get_json()["alerts"][0]
    assert alert["prompts"]["count"] == 1
    assert "Jordan Lee" not in summary.get_data(as_text=True)

    res = details(client, alert)
    assert "Jordan Lee" not in res.get_data(as_text=True)
    assert set(res.get_json()["prompts"][0]) == {"captured_at", "site", "severity", "findings", "prompt", "response"}


def test_prompt_list_does_not_show_the_address(client):
    upload(client, record(captured_at=at(-10)))
    res = client.get("/api/prompts?min_severity=NONE", headers=VIEWER)
    assert len(res.get_json()["prompts"]) == 1 and IP not in res.get_data(as_text=True)


def test_sender_cannot_claim_an_address(client):
    raise_alert(client)
    upload(client, {**record(captured_at=at(-10)), "src_ip": IP}, ip="10.9.9.9")
    assert alerts(client)[0]["prompts"]["count"] == 0


def test_provider_alerts_match_only_that_providers_site(client):
    assert client.put("/api/policy", data=json.dumps({"unlisted": "allow", "blocked": ["openai"]}),
                      headers=ADMIN).status_code == 200
    raise_alert(client)
    upload(client, record(prompt="on chatgpt", captured_at=at(-10)),
           record(prompt="on claude", site="claude", page_url="", captured_at=at(-10)))
    alert = next(a for a in alerts(client) if a["signal"] == "blocked_provider")
    assert alert["prompts"]["count"] == 1
    assert [p["prompt"] for p in details(client, alert).get_json()["prompts"]] == ["on chatgpt"]


def test_alert_prompts_needs_viewer_and_valid_arguments(client):
    assert client.get("/api/alerts/prompts", query_string={"src_ip": IP, "timestamp": at(0)}).status_code == 401
    assert client.get("/api/alerts/prompts", query_string={"src_ip": IP, "timestamp": at(0)},
                      headers=PROMPT).status_code == 401
    assert client.get("/api/alerts/prompts", query_string={"src_ip": IP}, headers=VIEWER).status_code == 400
    assert client.get("/api/alerts/prompts", query_string={"timestamp": at(0)}, headers=VIEWER).status_code == 400


def test_database_from_before_src_ip_is_migrated(tmp_path):
    path = tmp_path / "test.db"
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE prompts (id INTEGER PRIMARY KEY AUTOINCREMENT, received_at TEXT NOT NULL, "
        "captured_at TEXT NOT NULL, user_name TEXT NOT NULL, site TEXT NOT NULL, page_url TEXT NOT NULL, "
        "prompt TEXT NOT NULL, response TEXT NOT NULL, severity TEXT NOT NULL, findings TEXT NOT NULL, "
        "content_hash TEXT NOT NULL UNIQUE)"
    )
    conn.execute("INSERT INTO prompts (received_at, captured_at, user_name, site, page_url, prompt, response, "
                 "severity, findings, content_hash) VALUES (?, ?, 'A', 'chatgpt', '', 'old', '', 'NONE', '[]', 'h')",
                 (at(-10), at(-10)))
    conn.commit()
    conn.close()

    client = create_app(app_config(tmp_path, PROMPT_TOKEN=PROMPT_TOKEN)).test_client()
    raise_alert(client)
    assert alerts(client)[0]["prompts"]["count"] == 0  # no address stored, so it can't match
    assert len(client.get("/api/prompts?min_severity=NONE", headers=VIEWER).get_json()["prompts"]) == 1
