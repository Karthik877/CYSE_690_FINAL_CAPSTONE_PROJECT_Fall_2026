"""Experimental agent detection on the dashboard: fingerprints stored, scored per source per day."""

import json
import sqlite3
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from dashboard.app import create_app
from sensor.baseline import build_baselines
from sensor.detector import ApiCallEvent
from tests.test_dashboard import ADMIN, INGEST, VIEWER, app_config, event, flow, jsonl

AGENT = "10.0.0.7"
PERSON = "10.0.0.5"
SCRIPT_JA4 = "t13d181100_85036bcba153_d41ae481755e"
BROWSER_JA4 = "t13d1517h2_8daaf6152771_cb7bf5808d99"


@pytest.fixture
def client(tmp_path):
    return create_app(app_config(tmp_path)).test_client()


def fingerprinted(ts, src=AGENT, client_type="script"):
    ja4 = SCRIPT_JA4 if client_type == "script" else BROWSER_JA4
    return {**event(ts=ts, src=src), "client_fingerprint": ja4, "client_type": client_type}


def steady_agent(day):
    """A script calling the API once a minute for 40 minutes, a new connection each time."""
    start = datetime.fromisoformat(f"{day}T14:00:00+00:00")
    times = [(start + timedelta(minutes=i)).isoformat() for i in range(40)]
    return [fingerprinted(t) for t in times] + [flow(start=t, end=t, src=AGENT) for t in times]


def summary(client):
    return client.get("/api/summary", headers=VIEWER).get_json()


def test_steady_script_is_a_likely_agent_once_per_day(client):
    records = steady_agent("2026-09-17") + steady_agent("2026-09-18")
    records += [fingerprinted(f"2026-09-17T10:0{i}:00+00:00", src=PERSON, client_type="browser") for i in range(3)]
    assert client.post("/api/events", data=jsonl(*records), headers=INGEST).status_code == 200

    data = summary(client)
    rows = data["agents"]
    assert [(r["src_ip"], r["day"]) for r in rows] == [(AGENT, "2026-09-18"), (AGENT, "2026-09-17")]
    row = rows[0]
    assert row["agent_likely"] and row["score"] == 95 and row["connections"] == 40
    assert row["signals"] == ["regular_timing", "sustained_activity", "script_client"]
    assert data["totals"]["agents"] == 1


def test_fingerprints_are_stored(client):
    client.post("/api/events", data=jsonl(fingerprinted("2026-09-17T14:00:00+00:00")), headers=INGEST)
    recent = summary(client)["recent"][0]
    assert (recent["client_fingerprint"], recent["client_type"]) == (SCRIPT_JA4, "script")


def test_script_use_is_judged_against_the_baseline(client):
    # Ten days of browser-only use: fingerprinted history with no script connections.
    history = [ApiCallEvent(**fingerprinted(f"2026-09-{d:02d}T14:{m:02d}:00+00:00", client_type="browser"))
               for d in range(1, 11) for m in (0, 10, 20)]
    baselines = build_baselines(history, tz=ZoneInfo("UTC"))
    body = json.dumps({"version": 1, "timezone": "UTC", "sources": {ip: b.to_dict() for ip, b in baselines.items()}})
    # Six script connections at irregular times: no timing signal.
    day = [fingerprinted(f"2026-09-17T14:{m:02d}:00+00:00") for m in (0, 7, 9, 30, 31, 50)]
    client.post("/api/events", data=jsonl(*day), headers=INGEST)

    weak = summary(client)["agents"]
    assert [(r["signals"], r["agent_likely"]) for r in weak] == [(["script_client"], False)]

    assert client.put("/api/baseline", data=body, headers=ADMIN).status_code == 200
    rows = summary(client)["agents"]
    assert [(r["signals"], r["agent_likely"]) for r in rows] == [(["new_script_client"], True)]
    assert "none in this source's 10 fingerprinted baseline days" in rows[0]["evidence"][0]


def test_no_signals_no_rows(client):
    client.post("/api/events", data=jsonl(event(), event(src=PERSON, ts="2026-09-17T15:00:00+00:00")), headers=INGEST)
    data = summary(client)
    assert data["agents"] == [] and data["totals"]["agents"] == 0


def test_database_from_before_fingerprints_is_migrated(tmp_path):
    conn = sqlite3.connect(tmp_path / "test.db")
    conn.execute(
        "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, src_ip TEXT NOT NULL, "
        "dst_ip TEXT NOT NULL, dst_port INTEGER NOT NULL, hostname TEXT NOT NULL, provider TEXT NOT NULL, "
        "usage_type TEXT NOT NULL DEFAULT 'api', detection_method TEXT NOT NULL, packet_bytes INTEGER NOT NULL, "
        "UNIQUE (timestamp, src_ip, dst_ip, dst_port, hostname, detection_method))"
    )
    conn.execute("INSERT INTO events (timestamp, src_ip, dst_ip, dst_port, hostname, provider, detection_method, "
                 "packet_bytes) VALUES ('2026-09-17T14:00:00+00:00', '10.0.0.5', '1.2.3.4', 443, 'api.openai.com', "
                 "'openai', 'tls_sni', 500)")
    conn.commit()
    conn.close()

    client = create_app(app_config(tmp_path)).test_client()
    client.post("/api/events", data=jsonl(fingerprinted("2026-09-17T14:01:00+00:00")), headers=INGEST)
    recent = summary(client)["recent"]
    assert [(e["client_type"], e["client_fingerprint"]) for e in recent] == [("script", SCRIPT_JA4), ("", "")]
