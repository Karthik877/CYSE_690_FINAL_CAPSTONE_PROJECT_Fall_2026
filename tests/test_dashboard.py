import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import sqlite3

import pytest

from dashboard.app import create_app
from sensor.baseline import build_baselines
from sensor.providers import LLM_PROVIDERS, PROVIDER_NAMES

FIXTURES = Path(__file__).parent / "fixtures"
PASSWORD = "test-viewer-password"
TOKEN = "test-ingest-token-0123456789"
ADMIN_TOKEN = "test-admin-token-0123456789"
VIEWER = {"Authorization": "Basic " + base64.b64encode(f"soc:{PASSWORD}".encode()).decode()}
INGEST = {"Authorization": f"Bearer {TOKEN}"}
ADMIN = {"Authorization": f"Bearer {ADMIN_TOKEN}"}


def event(ts="2026-09-17T14:00:00+00:00", src="10.0.0.5", provider="openai"):
    return {
        "timestamp": ts,
        "src_ip": src,
        "dst_ip": "1.2.3.4",
        "dst_port": 443,
        "hostname": f"api.{provider}.com",
        "provider": provider,
        "usage_type": "api",
        "detection_method": "tls_sni",
        "packet_bytes": 500,
    }


def flow(start="2026-09-17T14:00:00+00:00", end="2026-09-17T14:01:00+00:00", src="10.0.0.5",
         bytes_up=1000, bytes_down=5000):
    return {
        "record": "flow",
        "start": start,
        "end": end,
        "src_ip": src,
        "dst_ip": "1.2.3.4",
        "dst_port": 443,
        "protocol": "tcp",
        "hostname": "api.openai.com",
        "provider": "openai",
        "usage_type": "api",
        "bytes_up": bytes_up,
        "bytes_down": bytes_down,
        "packets": 20,
    }


def jsonl(*events):
    return "\n".join(json.dumps(e) for e in events)


def app_config(tmp_path, **overrides):
    config = {
        "DB_PATH": str(tmp_path / "test.db"),
        "USERNAME": "soc",
        "PASSWORD": PASSWORD,
        "INGEST_TOKEN": TOKEN,
        "ADMIN_TOKEN": ADMIN_TOKEN,
        "TIMEZONE": "UTC",
        # Test data uses fixed dates, which a retention period would eventually delete.
        "RETENTION_DAYS": 0,
    }
    config.update(overrides)
    return config


@pytest.fixture
def client(tmp_path):
    return create_app(app_config(tmp_path)).test_client()


def test_refuses_to_start_without_credentials(tmp_path):
    with pytest.raises(RuntimeError):
        create_app({"DB_PATH": str(tmp_path / "x.db"), "PASSWORD": None, "INGEST_TOKEN": None,
                    "ADMIN_TOKEN": None})


def test_viewer_auth_required(client):
    resp = client.get("/")
    assert resp.status_code == 302 and resp.headers["Location"] == "/login"
    resp = client.get("/api/summary")
    assert resp.status_code == 401
    # No Basic challenge, so browsers show the login page rather than their own popup.
    assert "WWW-Authenticate" not in resp.headers
    bad = {"Authorization": "Basic " + base64.b64encode(b"soc:wrong").decode()}
    assert client.get("/api/summary", headers=bad).status_code == 401
    assert client.get("/", headers=VIEWER).status_code == 200


def test_settings_window_page_needs_sign_in(client):
    # /settings is the page the Settings button opens in its own window: the dashboard page itself.
    resp = client.get("/settings")
    assert resp.status_code == 302 and resp.headers["Location"] == "/login"
    page = client.get("/settings", headers=VIEWER)
    assert page.status_code == 200 and b'id="settings-dialog"' in page.data


def sign_in(client, username="soc", password=PASSWORD):
    return client.post("/login", data={"username": username, "password": password})


def test_login_page_signs_in_with_a_session_cookie(client):
    page = client.get("/login")
    assert page.status_code == 200 and b'action="/login"' in page.data
    resp = sign_in(client)
    assert resp.status_code == 302 and resp.headers["Location"] == "/"
    cookie = resp.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert client.get("/").status_code == 200
    assert client.get("/api/summary").status_code == 200
    assert client.get("/login").headers["Location"] == "/"


def test_login_rejects_wrong_credentials(client):
    for username, password in (("soc", "wrong"), ("admin", PASSWORD), ("", "")):
        resp = sign_in(client, username, password)
        assert resp.status_code == 401
        assert b"Wrong username or password" in resp.data
        assert "Set-Cookie" not in resp.headers
    assert client.get("/api/summary").status_code == 401


def test_login_page_escapes_the_username(client):
    resp = sign_in(client, '"><script>alert(1)</script>', "wrong")
    assert b"<script>alert(1)</script>" not in resp.data


def test_logout_ends_the_session(client):
    sign_in(client)
    resp = client.post("/logout")
    assert resp.status_code == 302 and resp.headers["Location"] == "/login"
    assert client.get("/api/summary").status_code == 401


def test_session_expires_after_session_hours(tmp_path, monkeypatch):
    import time
    client = create_app(app_config(tmp_path, SESSION_HOURS=1)).test_client()
    sign_in(client)
    assert client.get("/api/summary").status_code == 200
    later = time.time() + 2 * 3600
    monkeypatch.setattr(time, "time", lambda: later)
    assert client.get("/api/summary").status_code == 401


def test_changing_the_password_signs_everyone_out(tmp_path):
    client = create_app(app_config(tmp_path)).test_client()
    sign_in(client)
    cookie = client.get_cookie("llm_dashboard_session").value
    other = create_app(app_config(tmp_path, PASSWORD="a-different-viewer-password")).test_client()
    other.set_cookie("llm_dashboard_session", cookie)
    assert other.get("/api/summary").status_code == 401


def test_repeated_failed_logins_are_blocked(client):
    for _ in range(10):
        assert sign_in(client, password="wrong").status_code == 401
    resp = sign_in(client)
    assert resp.status_code == 429 and b"Too many failed sign-ins" in resp.data
    assert client.get("/api/summary").status_code == 401


def test_ingest_requires_token(client):
    assert client.post("/api/events", data=jsonl(event())).status_code == 401
    assert client.post("/api/events", data=jsonl(event()), headers={"Authorization": "Bearer nope"}).status_code == 401


def test_ingest_jsonl_and_dedupe(client):
    body = jsonl(event(), event(ts="2026-09-17T15:00:00+00:00"))
    resp = client.post("/api/events", data=body, headers=INGEST)
    assert resp.get_json() == {"received": 2, "inserted": 2, "duplicates": 0,
                               "flows_received": 0, "flows_inserted": 0, "alerts_skipped": 0, "expired": 0}
    resp = client.post("/api/events", data=body, headers=INGEST)
    assert resp.get_json() == {"received": 2, "inserted": 0, "duplicates": 2,
                               "flows_received": 0, "flows_inserted": 0, "alerts_skipped": 0, "expired": 0}


def test_ingest_stores_flows_and_dedupes_them(client):
    body = jsonl(event(), flow(start="2026-09-17T10:00:00-04:00", end="2026-09-17T10:01:00-04:00"))
    resp = client.post("/api/events", data=body, headers=INGEST)
    assert resp.status_code == 200
    assert resp.get_json()["flows_received"] == 1
    assert resp.get_json()["flows_inserted"] == 1
    resp = client.post("/api/events", data=body, headers=INGEST)
    assert resp.get_json()["flows_inserted"] == 0

    top = client.get("/api/summary", headers=VIEWER).get_json()["sources"][0]
    assert (top["bytes_up"], top["bytes_down"]) == (1000, 5000)


def test_ingest_skips_alert_records(client):
    # Live capture writes alerts into the same JSONL; they used to fail the whole upload.
    alert = {"record": "alert", "timestamp": "2026-09-17T14:00:00+00:00", "src_ip": "10.0.0.5",
             "signal": "off_hours", "severity": "LOW", "baseline_status": "cold_start",
             "reason": "test", "provider": "openai", "hostname": "api.openai.com"}
    resp = client.post("/api/events", data=jsonl(event(), flow(), alert), headers=INGEST)
    assert resp.status_code == 200
    assert resp.get_json()["alerts_skipped"] == 1
    assert resp.get_json()["inserted"] == 1


def test_ingest_rejects_malformed_flow(client):
    resp = client.post("/api/events", data=jsonl({"record": "flow", "src_ip": "10.0.0.5"}), headers=INGEST)
    assert resp.status_code == 400


def test_ingest_accepts_events_without_usage_type(client):
    legacy = event()
    del legacy["usage_type"]
    client.post("/api/events", data=jsonl(legacy), headers=INGEST)
    recent = client.get("/api/summary", headers=VIEWER).get_json()["recent"]
    assert recent[0]["usage_type"] == "api"


def test_sqlite_db_from_before_usage_type_is_migrated(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, "
            "src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL, dst_port INTEGER NOT NULL, "
            "hostname TEXT NOT NULL, provider TEXT NOT NULL, detection_method TEXT NOT NULL, "
            "packet_bytes INTEGER NOT NULL, "
            "UNIQUE (timestamp, src_ip, dst_ip, dst_port, hostname, detection_method))"
        )
        conn.execute(
            "INSERT INTO events (timestamp, src_ip, dst_ip, dst_port, hostname, provider, "
            "detection_method, packet_bytes) VALUES "
            "('2026-09-17T14:00:00+00:00', '10.0.0.5', '1.2.3.4', 443, 'api.openai.com', "
            "'openai', 'tls_sni', 500)"
        )
    client = create_app({
        "DB_PATH": str(path), "PASSWORD": PASSWORD,
        "INGEST_TOKEN": TOKEN, "ADMIN_TOKEN": ADMIN_TOKEN, "TIMEZONE": "UTC",
    }).test_client()
    data = client.get("/api/summary", headers=VIEWER).get_json()
    assert data["recent"][0]["usage_type"] == "api"
    resp = client.post("/api/events", data=jsonl(event(ts="2026-09-17T15:00:00+00:00")), headers=INGEST)
    assert resp.get_json()["inserted"] == 1


def test_ingest_rejects_malformed_event(client):
    resp = client.post("/api/events", data='{"timestamp": "x"}', headers=INGEST)
    assert resp.status_code == 400
    assert "line 1" in resp.get_json()["error"]


def baseline_body(tz="UTC"):
    """Ten days of steady 14:00 OpenAI use from 10.0.0.5, in the CLI's --build-baseline format."""
    from zoneinfo import ZoneInfo

    from sensor.detector import ApiCallEvent

    history = [ApiCallEvent(**event(ts=f"2026-09-{d:02d}T14:{m:02d}:00+00:00"))
               for d in range(1, 11) for m in (0, 10, 20)]
    baselines = build_baselines(history, tz=ZoneInfo(tz))
    return json.dumps({"version": 1, "timezone": tz,
                       "sources": {ip: b.to_dict() for ip, b in baselines.items()}})


def test_config_uploads_require_token(client):
    assert client.put("/api/baseline", data=baseline_body()).status_code == 401
    assert client.put("/api/policy", data="{}").status_code == 401
    assert client.delete("/api/baseline").status_code == 401
    assert client.put("/api/baseline", data=baseline_body(), headers=VIEWER).status_code == 401


def test_ingest_token_cannot_change_detection_rules(client):
    # Every sensor holds the ingest token; it must not be able to weaken scoring.
    assert client.put("/api/baseline", data=baseline_body(), headers=INGEST).status_code == 401
    assert client.put("/api/policy", data="{}", headers=INGEST).status_code == 401
    assert client.delete("/api/baseline", headers=INGEST).status_code == 401
    assert client.delete("/api/policy", headers=INGEST).status_code == 401
    # And the admin token isn't an upload credential either.
    assert client.post("/api/events", data=jsonl(event()), headers=ADMIN).status_code == 401


def test_summary_without_baseline_or_policy(client):
    client.post("/api/events", data=jsonl(event()), headers=INGEST)
    data = client.get("/api/summary", headers=VIEWER).get_json()
    assert data["model"]["baseline"] is None
    assert data["model"]["policy"] is None
    assert data["sources"][0]["baseline_status"] == "cold_start"


def test_baseline_upload_switches_scoring_to_baselines(client):
    resp = client.put("/api/baseline", data=baseline_body(), headers=ADMIN)
    assert resp.get_json() == {"sources": 1, "timezone": "UTC"}
    # A provider this source has never used, at 03:00 when it is never active.
    test_day = [event(ts=f"2026-09-17T03:0{i}:00+00:00", provider="anthropic") for i in range(3)]
    client.post("/api/events", data=jsonl(*test_day), headers=INGEST)

    data = client.get("/api/summary", headers=VIEWER).get_json()
    assert data["model"]["baseline"]["sources"] == 1
    top = data["sources"][0]
    assert top["baseline_status"] == "baseline"
    assert top["baseline_days"] == 10
    signals = {a["signal"] for a in data["alerts"]}
    assert {"provider_switching", "off_hours"} <= signals
    assert all(a["baseline_status"] == "baseline" for a in data["alerts"])
    assert data["totals"]["alerts"] == len(data["alerts"])
    assert data["alerts"] == sorted(data["alerts"], key=lambda a: a["timestamp"], reverse=True)

    assert client.delete("/api/baseline", headers=ADMIN).get_json() == {"deleted": True}
    data = client.get("/api/summary", headers=VIEWER).get_json()
    assert data["model"]["baseline"] is None
    assert data["sources"][0]["baseline_status"] == "cold_start"


def test_baseline_upload_rejects_bad_files(client):
    resp = client.put("/api/baseline", data=baseline_body(tz="America/New_York"), headers=ADMIN)
    assert resp.status_code == 400
    assert "rebuild it with --timezone UTC" in resp.get_json()["error"]
    assert client.put("/api/baseline", data="not json", headers=ADMIN).status_code == 400
    assert client.put("/api/baseline", data='{"version": 99}', headers=ADMIN).status_code == 400
    assert client.put("/api/baseline", data='{"version": 1, "timezone": "UTC", "sources": {"x": 1}}',
                      headers=ADMIN).status_code == 400
    assert client.get("/api/summary", headers=VIEWER).get_json()["model"]["baseline"] is None


def test_policy_upload_flags_blocked_provider(client):
    policy = {"unlisted": "allow", "blocked": ["deepseek"]}
    assert client.put("/api/policy", data=json.dumps(policy), headers=ADMIN).status_code == 200
    client.post("/api/events", data=jsonl(event(provider="deepseek")), headers=INGEST)

    data = client.get("/api/summary", headers=VIEWER).get_json()
    assert data["model"]["policy"]["unlisted"] == "allow"
    assert data["sources"][0]["severity"] == "HIGH"
    assert [a["signal"] for a in data["alerts"]] == ["blocked_provider"]
    assert data["totals"]["alerts_high"] == 1

    assert client.delete("/api/policy", headers=ADMIN).get_json() == {"deleted": True}
    assert client.delete("/api/policy", headers=ADMIN).get_json() == {"deleted": False}
    assert client.get("/api/summary", headers=VIEWER).get_json()["model"]["policy"] is None


def test_policy_upload_rejects_unknown_provider(client):
    resp = client.put("/api/policy", data='{"blocked": ["not-a-provider"]}', headers=ADMIN)
    assert resp.status_code == 400
    assert "unknown provider" in resp.get_json()["error"]


def test_alerts_without_baseline_use_fixed_thresholds(client):
    client.post("/api/events", data=jsonl(event(ts="2026-09-17T23:30:00+00:00")), headers=INGEST)
    alerts = client.get("/api/summary", headers=VIEWER).get_json()["alerts"]
    assert [(a["signal"], a["baseline_status"]) for a in alerts] == [("off_hours", "cold_start")]


def test_summary_runs_behavior_analytics(client):
    # Four providers back to back is three switches, over the provider_threshold of 2.
    events = [event(ts=f"2026-09-17T23:{30 + i}:00+00:00", src="10.0.0.9", provider=p)
              for i, p in enumerate(("openai", "anthropic", "google", "mistral"))]
    events.append(event(src="10.0.0.5"))
    client.post("/api/events", data=jsonl(*events), headers=INGEST)

    data = client.get("/api/summary", headers=VIEWER).get_json()
    assert data["totals"]["events"] == 5
    assert data["totals"]["sources"] == 2
    assert data["totals"]["medium"] == 1
    assert data["by_hour"][23] == 4
    assert data["by_hour"][14] == 1

    top = data["sources"][0]
    assert top["src_ip"] == "10.0.0.9"
    assert top["day"] == "2026-09-17"
    assert top["severity"] == "MEDIUM"
    assert top["risk_score"] == 60
    assert top["signals"] == ["off_hours", "provider_switching"]
    assert data["sources"][1]["severity"] == "LOW"


def test_summary_counts_each_source_once_across_days(client):
    events = [event(ts=f"2026-09-{d}T14:00:00+00:00") for d in (15, 16, 17)]
    client.post("/api/events", data=jsonl(*events), headers=INGEST)
    data = client.get("/api/summary", headers=VIEWER).get_json()
    assert data["totals"]["sources"] == 1
    assert [s["day"] for s in data["sources"]] == ["2026-09-17", "2026-09-16", "2026-09-15"]


def test_summary_time_range_filter(client):
    client.post("/api/events", data=jsonl(event(ts="2020-01-01T00:00:00+00:00")), headers=INGEST)
    assert client.get("/api/summary?hours=24", headers=VIEWER).get_json()["totals"]["events"] == 0
    assert client.get("/api/summary", headers=VIEWER).get_json()["totals"]["events"] == 1


def test_timestamps_normalized_to_utc(client):
    client.post("/api/events", data=jsonl(event(ts="2026-09-17T10:00:00-04:00")), headers=INGEST)
    recent = client.get("/api/summary", headers=VIEWER).get_json()["recent"]
    assert recent[0]["timestamp"] == "2026-09-17T14:00:00+00:00"


def test_ingest_pcap(client):
    data = (FIXTURES / "sample_llm_traffic.pcap").read_bytes()
    resp = client.post(
        "/api/events", data=data,
        headers={**INGEST, "Content-Type": "application/vnd.tcpdump.pcap"},
    )
    assert resp.status_code == 200
    assert resp.get_json()["inserted"] > 0


def test_upload_size_limit(tmp_path):
    client = create_app(app_config(tmp_path, MAX_CONTENT_LENGTH=100)).test_client()
    resp = client.post("/api/events", data=jsonl(event(), event(ts="2026-09-17T15:00:00+00:00")), headers=INGEST)
    assert resp.status_code == 413


def test_upload_size_limit_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("DASHBOARD_MAX_UPLOAD_MB", "3")
    app = create_app(app_config(tmp_path))
    assert app.config["MAX_CONTENT_LENGTH"] == 3 * 1024 * 1024


def test_proxy_headers_ignored_unless_behind_proxy(tmp_path):
    from flask import request

    for behind_proxy, expected in ((False, "http"), (True, "https")):
        app = create_app(app_config(tmp_path, BEHIND_PROXY=behind_proxy))

        @app.get("/scheme")
        def scheme():
            return request.scheme

        resp = app.test_client().get("/scheme", headers={"X-Forwarded-Proto": "https"})
        assert resp.get_data(as_text=True) == expected


def test_sqlite_uses_wal_mode(tmp_path):
    create_app(app_config(tmp_path))
    with sqlite3.connect(tmp_path / "test.db") as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_serve_starts_waitress_with_options(tmp_path, monkeypatch):
    from dashboard import serve

    monkeypatch.setenv("DASHBOARD_DB", str(tmp_path / "serve.db"))
    monkeypatch.setenv("DASHBOARD_PASSWORD", PASSWORD)
    monkeypatch.setenv("DASHBOARD_INGEST_TOKEN", TOKEN)
    monkeypatch.setenv("DASHBOARD_ADMIN_TOKEN", ADMIN_TOKEN)
    calls = []
    monkeypatch.setattr(serve, "serve", lambda app, **kwargs: calls.append((app, kwargs)))

    assert serve.main(["--port", "9000", "--threads", "4"]) == 0
    app, kwargs = calls[0]
    assert kwargs == {"host": "127.0.0.1", "port": 9000, "threads": 4}
    assert app.test_client().get("/healthz").get_json() == {"status": "ok"}


def test_serve_refuses_to_start_without_credentials(monkeypatch):
    from dashboard import serve

    monkeypatch.delenv("DASHBOARD_PASSWORD", raising=False)
    monkeypatch.delenv("DASHBOARD_INGEST_TOKEN", raising=False)
    monkeypatch.delenv("DASHBOARD_ADMIN_TOKEN", raising=False)
    monkeypatch.setattr(serve, "serve", lambda app, **kwargs: pytest.fail("server started without credentials"))
    with pytest.raises(SystemExit):
        serve.main([])


@pytest.mark.parametrize("overrides, message", [
    ({"PASSWORD": "change-me"}, "DASHBOARD_PASSWORD is still a placeholder"),
    ({"INGEST_TOKEN": "change-me"}, "DASHBOARD_INGEST_TOKEN is still a placeholder"),
    ({"ADMIN_TOKEN": "change-me-please-0123456789"}, "DASHBOARD_ADMIN_TOKEN is still a placeholder"),
    ({"PASSWORD": "short-pass"}, "DASHBOARD_PASSWORD must be at least 16 characters"),
    ({"INGEST_TOKEN": "too-short-token"}, "DASHBOARD_INGEST_TOKEN must be at least 24 characters"),
    ({"ADMIN_TOKEN": None}, "DASHBOARD_ADMIN_TOKEN is not set"),
    ({"ADMIN_TOKEN": TOKEN}, "DASHBOARD_ADMIN_TOKEN must differ from DASHBOARD_INGEST_TOKEN"),
])
def test_refuses_weak_or_placeholder_secrets(tmp_path, overrides, message):
    with pytest.raises(RuntimeError, match=message):
        create_app(app_config(tmp_path, **overrides))


def test_env_template_values_are_refused(tmp_path):
    # The shipped template must never produce a running dashboard as-is.
    template = Path(__file__).parent.parent / "deploy" / "dashboard.env.example"
    values = dict(
        line.split("=", 1) for line in template.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    )
    with pytest.raises(RuntimeError):
        create_app(app_config(
            tmp_path,
            PASSWORD=values["DASHBOARD_PASSWORD"],
            INGEST_TOKEN=values["DASHBOARD_INGEST_TOKEN"],
            ADMIN_TOKEN=values["DASHBOARD_ADMIN_TOKEN"],
        ))


def days_ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


def summary_all(client):
    return client.get("/api/summary", headers=VIEWER).get_json()


def test_settings_have_defaults_and_need_the_admin_token(client):
    data = client.get("/api/settings", headers=VIEWER).get_json()
    assert data["values"] == {
        "retention_days": 0, "alert_log_retention_days": 0,
        "severity_blocked_provider": "HIGH", "severity_unapproved_provider": "MEDIUM",
        "severity_upload_limit": "HIGH", "severity_usage_increase": "MEDIUM",
        "severity_off_hours": "LOW", "severity_provider_switching": "LOW",
        "points_from": "SEVERITY", "points_blocked_provider": 70, "points_unapproved_provider": 40,
        "points_upload_limit": 70, "points_usage_increase": 40, "points_off_hours": 30,
        "points_provider_switching": 30,
        "upload_limit_web_mb": 0, "upload_limit_api_mb": 0,
        "baseline_schedule": "OFF", "baseline_training_days": 28, "baseline_exclude_anomalies": "EXCLUDE",
    } | {k: v for k, v in data["values"].items() if k.startswith("prompt_")}
    assert {f["category"] for f in data["fields"]} == set(data["categories"]) == {
        "general", "severity", "uploads", "prompts", "baselines"}
    assert client.get("/api/settings").status_code == 401
    for headers in ({}, VIEWER, INGEST):
        assert client.put("/api/settings", json={"retention_days": 30}, headers=headers).status_code == 401
    resp = client.put("/api/settings", json={"retention_days": 15}, headers=ADMIN)
    assert resp.status_code == 200
    assert resp.get_json()["values"]["retention_days"] == 15


@pytest.mark.parametrize("body, message", [
    ({"retention_days": -1}, "between 0 and 3650"),
    ({"retention_days": 4000}, "between 0 and 3650"),
    ({"retention_days": "30"}, "whole number"),
    ({"retention_days": True}, "whole number"),
    ({"retention_days": 1.5}, "whole number"),
    ({"no_such_setting": 1}, "unknown setting"),
    ({"severity_off_hours": "CRITICAL"}, "must be one of LOW, MEDIUM, HIGH"),
    ({"severity_off_hours": 70}, "must be one of"),
    ({"upload_limit_web_mb": -5}, "between 0 and 100000"),
    ({"points_off_hours": 101}, "between 0 and 100"),
    ({"points_from": "MANUAL"}, "must be one of SEVERITY, CUSTOM"),
])
def test_settings_reject_bad_values(client, body, message):
    resp = client.put("/api/settings", json=body, headers=ADMIN)
    assert resp.status_code == 400 and message in resp.get_json()["error"]
    assert client.get("/api/settings", headers=VIEWER).get_json()["values"]["retention_days"] == 0


def test_retention_deletes_old_records_when_saved(client):
    body = jsonl(event(ts=days_ago(40)), event(ts=days_ago(5), src="10.0.0.6"),
                 flow(start=days_ago(40), end=days_ago(40)), flow(start=days_ago(5), end=days_ago(5), src="10.0.0.6"))
    client.post("/api/events", data=body, headers=INGEST)
    assert summary_all(client)["totals"]["events"] == 2

    resp = client.put("/api/settings", json={"retention_days": 30}, headers=ADMIN).get_json()
    last = resp["retention"]["last_run"]
    assert (last["events_deleted"], last["flows_deleted"]) == (1, 1)
    data = summary_all(client)
    assert [e["src_ip"] for e in data["recent"]] == ["10.0.0.6"]
    assert data["retention"]["days"] == 30


def test_uploads_older_than_retention_are_dropped(tmp_path):
    client = create_app(app_config(tmp_path, RETENTION_DAYS=30)).test_client()
    body = jsonl(event(ts=days_ago(40)), event(ts=days_ago(1)), flow(start=days_ago(40), end=days_ago(40)))
    resp = client.post("/api/events", data=body, headers=INGEST).get_json()
    assert (resp["received"], resp["inserted"], resp["flows_inserted"], resp["expired"]) == (2, 1, 0, 2)


def test_retention_runs_at_startup(tmp_path):
    client = create_app(app_config(tmp_path)).test_client()
    client.post("/api/events", data=jsonl(event(ts=days_ago(40)), event(ts=days_ago(1))), headers=INGEST)
    restarted = create_app(app_config(tmp_path, RETENTION_DAYS=30)).test_client()
    assert summary_all(restarted)["totals"]["events"] == 1


def test_saved_retention_overrides_the_environment_default(tmp_path):
    client = create_app(app_config(tmp_path, RETENTION_DAYS=30)).test_client()
    client.put("/api/settings", json={"retention_days": 0}, headers=ADMIN)
    resp = client.post("/api/events", data=jsonl(event(ts=days_ago(400))), headers=INGEST).get_json()
    assert resp["inserted"] == 1 and resp["expired"] == 0


def test_refuses_to_start_with_a_bad_retention_default(tmp_path):
    with pytest.raises(RuntimeError, match="DASHBOARD_RETENTION_DAYS"):
        create_app(app_config(tmp_path, RETENTION_DAYS=-1))


def test_deleted_records_are_overwritten(tmp_path):
    client = create_app(app_config(tmp_path)).test_client()
    client.post("/api/events", data=jsonl(event(ts=days_ago(40), src="10.99.88.77")), headers=INGEST)
    client.put("/api/settings", json={"retention_days": 30}, headers=ADMIN)
    raw = b"".join(p.read_bytes() for p in tmp_path.glob("test.db*"))
    assert b"10.99.88.77" not in raw


def test_policy_editor_reads_the_stored_policy(client):
    assert client.get("/api/policy").status_code == 401
    data = client.get("/api/policy", headers=VIEWER).get_json()
    assert data["policy"] is None and data["updated_at"] is None
    providers = {p["id"]: p for p in data["providers"]}
    assert set(providers) == set(LLM_PROVIDERS)
    assert providers["openai"] == {"id": "openai", "name": "OpenAI (ChatGPT)", "usage": ["api", "web"]}
    # Only usage types the sensor can see are offered.
    assert providers["microsoft_copilot"]["usage"] == ["web"]
    assert providers["cohere"]["usage"] == ["api"]

    policy = {
        "unlisted": "allow",
        "approved": ["anthropic", "openai:api"],
        "blocked": ["deepseek", "openai:web"],
        "groups": {"research": {"members": ["10.0.2.15", "10.0.2.16"], "approved": ["google:web"], "blocked": []}},
    }
    assert client.put("/api/policy", json=policy, headers=ADMIN).status_code == 200
    data = client.get("/api/policy", headers=VIEWER).get_json()
    assert data["policy"] == policy and data["updated_at"]


@pytest.mark.parametrize("policy", [
    {"groups": {"a": {"members": ["not-an-ip"]}}},
    {"groups": {"a": {"members": 5}}},
    {"groups": ["a"]},
])
def test_policy_upload_rejects_malformed_groups(client, policy):
    resp = client.put("/api/policy", json=policy, headers=ADMIN)
    assert resp.status_code == 400
    assert client.get("/api/policy", headers=VIEWER).get_json()["policy"] is None


def test_every_provider_has_a_display_name():
    assert set(PROVIDER_NAMES) == set(LLM_PROVIDERS)


def test_severity_settings_change_alert_severity(client):
    client.post("/api/events", data=jsonl(event(ts="2026-09-17T03:00:00+00:00")), headers=INGEST)
    alerts = summary_all(client)["alerts"]
    assert [(a["signal"], a["severity"]) for a in alerts] == [("off_hours", "LOW")]
    client.put("/api/settings", json={"severity_off_hours": "HIGH"}, headers=ADMIN)
    data = summary_all(client)
    assert [(a["signal"], a["severity"]) for a in data["alerts"]] == [("off_hours", "HIGH")]
    assert data["sources"][0]["severity"] == "HIGH"


def test_custom_points_change_the_daily_score_but_not_alert_severity(client):
    client.post("/api/events", data=jsonl(event(ts="2026-09-17T03:00:00+00:00")), headers=INGEST)
    before = summary_all(client)["sources"][0]
    assert (before["risk_score"], before["severity"]) == (30, "LOW")
    # Custom points are saved but unused until Points from is Custom.
    client.put("/api/settings", json={"points_off_hours": 75}, headers=ADMIN)
    assert summary_all(client)["sources"][0]["risk_score"] == 30
    client.put("/api/settings", json={"points_from": "CUSTOM"}, headers=ADMIN)
    data = summary_all(client)
    assert (data["sources"][0]["risk_score"], data["sources"][0]["severity"]) == (75, "HIGH")
    assert [(a["signal"], a["severity"]) for a in data["alerts"]] == [("off_hours", "LOW")]
    # Zero points leaves the signal on the alert list but out of the daily score.
    client.put("/api/settings", json={"points_off_hours": 0}, headers=ADMIN)
    assert summary_all(client)["sources"][0]["risk_score"] == 0


def test_upload_limit_setting_raises_alerts(client):
    chat = flow(bytes_up=12 * 1024 * 1024) | {"usage_type": "web", "hostname": "chatgpt.com"}
    client.post("/api/events", data=jsonl(event(), chat), headers=INGEST)
    assert "upload_limit" not in summary_all(client)["sources"][0]["signals"]
    client.put("/api/settings", json={"upload_limit_web_mb": 10}, headers=ADMIN)
    data = summary_all(client)
    assert "upload_limit" in data["sources"][0]["signals"]
    assert [a["signal"] for a in data["alerts"] if a["signal"] == "upload_limit"] == ["upload_limit"]


def test_high_alerts_listed_separately_past_the_alert_limit(client, monkeypatch):
    import dashboard.app as dashboard_app

    monkeypatch.setattr(dashboard_app, "ALERT_LIMIT", 1)
    policy = {"unlisted": "flag", "blocked": ["deepseek"]}
    assert client.put("/api/policy", data=json.dumps(policy), headers=ADMIN).status_code == 200
    older_high = event(ts="2026-09-17T14:00:00+00:00", provider="deepseek")
    newer_medium = event(ts="2026-09-17T15:00:00+00:00", provider="mistral")
    client.post("/api/events", data=jsonl(older_high, newer_medium), headers=INGEST)

    data = client.get("/api/summary", headers=VIEWER).get_json()

    assert [a["signal"] for a in data["alerts"]] == ["unapproved_provider"]
    assert [(a["signal"], a["severity"]) for a in data["high_alerts"]] == [("blocked_provider", "HIGH")]
    assert data["totals"]["alerts_high"] == 1


def test_alerts_close_with_a_resolution_under_the_signed_in_account(client):
    client.post("/api/events", data=jsonl(event(ts="2026-09-17T03:00:00+00:00")), headers=INGEST)
    alert = summary_all(client)["alerts"][0]
    assert alert["closed"] is None
    key = {k: alert[k] for k in ("timestamp", "src_ip", "signal")}

    assert client.post("/api/alerts/close", json=key | {"resolution": "BENIGN"}).status_code == 401
    resp = client.post("/api/alerts/close", json=key, headers=VIEWER)
    assert resp.status_code == 400 and "resolution must be one of" in resp.get_json()["error"]
    resp = client.post("/api/alerts/close", json=key | {"resolution": "MAYBE"}, headers=VIEWER)
    assert resp.status_code == 400
    missing = key | {"resolution": "BENIGN", "timestamp": "2026-09-17T04:00:00+00:00"}
    assert client.post("/api/alerts/close", json=missing, headers=VIEWER).status_code == 404
    assert client.post("/api/alerts/reopen", json=key, headers=VIEWER).status_code == 409

    # A name in the body is ignored: the log records the account that is signed in.
    body = key | {"resolution": "FALSE_POSITIVE", "note": " approved project ", "name": "Somebody Else"}
    assert client.post("/api/alerts/close", json=body, headers=VIEWER).status_code == 200
    closed = summary_all(client)["alerts"][0]["closed"]
    assert (closed["by_name"], closed["resolution"], closed["note"]) == ("soc", "FALSE_POSITIVE", "approved project")
    assert client.post("/api/alerts/close", json=key | {"resolution": "BENIGN"}, headers=VIEWER).status_code == 409

    sign_in(client)  # the login form's session works the same way
    assert client.post("/api/alerts/reopen", json=key | {"note": "new evidence"}).status_code == 200
    assert summary_all(client)["alerts"][0]["closed"] is None

    log = client.get("/api/alerts/log", headers=VIEWER).get_json()["actions"]
    assert [(e["action"], e["resolution"], e["by_name"]) for e in log] == [
        ("reopened", "", "soc"), ("closed", "FALSE_POSITIVE", "soc")]
    assert log[1]["severity"] == "LOW" and log[1]["client_ip"] and log[0]["note"] == "new evidence"
    assert (log[1]["provider"], log[1]["baseline_status"]) == (alert["provider"], "cold_start")
    assert client.get("/api/alerts/log").status_code == 200  # signed in by session now


def test_alert_log_written_before_resolutions_still_loads(tmp_path):
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE alert_actions (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, "
                 "action TEXT NOT NULL, alert_time TEXT NOT NULL, src_ip TEXT NOT NULL, signal TEXT NOT NULL, "
                 "severity TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '', by_name TEXT NOT NULL, "
                 "note TEXT NOT NULL DEFAULT '', client_ip TEXT NOT NULL DEFAULT '')")
    conn.execute("INSERT INTO alert_actions (at, action, alert_time, src_ip, signal, by_name) "
                 "VALUES ('2026-12-02T00:00:00+00:00', 'closed', 't', '10.0.0.5', 'off_hours', 'Dana')")
    conn.commit(); conn.close()
    client = create_app(app_config(tmp_path, DB_PATH=str(db))).test_client()
    log = client.get("/api/alerts/log", headers=VIEWER).get_json()["actions"]
    assert [(e["by_name"], e["resolution"]) for e in log] == [("Dana", "")]


def test_alert_log_retention_is_separate_and_keeps_everything_by_default(client, tmp_path):
    conn = sqlite3.connect(tmp_path / "test.db")
    for at in ("2026-01-01T00:00:00+00:00", datetime.now(timezone.utc).isoformat(timespec="seconds")):
        conn.execute("INSERT INTO alert_actions (at, action, alert_time, src_ip, signal, by_name) "
                     "VALUES (?, 'closed', 't', '10.0.0.5', 'off_hours', 'soc')", (at,))
    conn.commit(); conn.close()
    log = lambda: client.get("/api/alerts/log", headers=VIEWER).get_json()["actions"]
    # Data retention doesn't touch the alert log, and its own default (0) keeps everything.
    client.put("/api/settings", json={"retention_days": 30}, headers=ADMIN)
    assert len(log()) == 2
    resp = client.put("/api/settings", json={"alert_log_retention_days": 3651}, headers=ADMIN)
    assert resp.status_code == 400
    client.put("/api/settings", json={"alert_log_retention_days": 30}, headers=ADMIN)
    assert [e["at"][:4] for e in log()] == [str(datetime.now(timezone.utc).year)]


def test_alert_log_page_needs_sign_in(client):
    assert client.get("/alert-log").headers["Location"] == "/login"
    page = client.get("/alert-log", headers=VIEWER)
    assert page.status_code == 200 and b'id="log"' in page.data
