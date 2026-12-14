"""Building baselines from stored data: training window, anomalies left out, and the schedule."""

import json
import sqlite3
from datetime import date, datetime, timedelta, timezone

import pytest

from dashboard.app import create_app
from sensor.analytics import BehaviorAnalyzer
from sensor.baseline import build_baselines, parse_baselines
from sensor.detector import ApiCallEvent
from sensor.policy import ProviderPolicy
from sensor.realtime import anomalous_records
from tests.test_dashboard import ADMIN, INGEST, VIEWER, app_config, event, jsonl

SRC = "10.0.0.5"
TODAY = datetime.now(timezone.utc).date()


def at(day: date, hour: int, minute: int = 0, src: str = SRC, provider: str = "openai") -> dict:
    return event(ts=f"{day.isoformat()}T{hour:02d}:{minute:02d}:00+00:00", src=src, provider=provider)


def normal_day(day: date) -> list[dict]:
    return [at(day, 14, m) for m in (0, 10, 20)]


def calls(records: list[dict]) -> list[ApiCallEvent]:
    return [ApiCallEvent(**r) for r in records]


@pytest.fixture
def client(tmp_path):
    return create_app(app_config(tmp_path, BASELINE_BUILD_IN_BACKGROUND=False)).test_client()


def stored_baseline(tmp_path):
    conn = sqlite3.connect(tmp_path / "test.db")
    row = conn.execute("SELECT body FROM config WHERE name = 'baseline'").fetchone()
    conn.close()
    return parse_baselines(json.loads(row[0]))[0] if row else None


def build(client, start: date, end: date, exclude=True, headers=ADMIN):
    return client.post("/api/baseline/build", json={"start": start.isoformat(), "end": end.isoformat(),
                                                    "exclude_anomalies": exclude}, headers=headers)


# --- Which records count as anomalous ---------------------------------------------------------

def test_only_the_risky_records_of_a_day_are_flagged():
    history = calls([r for d in range(1, 11) for r in normal_day(date(2026, 9, d))])
    analyzer = BehaviorAnalyzer(timezone="UTC", baselines=build_baselines(history),
                                policy=ProviderPolicy.from_dict({"unlisted": "allow", "blocked": ["deepseek"]}))
    day = date(2026, 9, 17)
    records = (normal_day(day)
               + [at(day, 14, 30, provider="anthropic")]      # a provider new to the source: kept
               + [at(day, 14, 40, provider="deepseek")]       # blocked by policy
               + [at(day, 3, 0), at(day, 3, 5)]               # hours the source is never active
               + [at(day, 15, m) for m in range(30)])         # a burst
    flagged, _ = anomalous_records(calls(records), [], analyzer)

    assert flagged.isdisjoint(range(4))                       # the normal calls and the new provider stay
    assert {4, 5, 6} <= flagged                                # the blocked call and both 03:00 calls
    burst = set(range(7, 37))
    assert len(flagged & burst) >= 25                         # nearly the whole burst


def test_sources_without_a_baseline_keep_their_hours():
    day = date(2026, 9, 17)
    # 25 calls in 25 minutes at 02:00: outside fixed working hours, and over the 20-call burst threshold.
    records = [at(day, 2, m, src="10.0.0.9") for m in range(25)]
    flagged, _ = anomalous_records(calls(records), [], BehaviorAnalyzer(timezone="UTC"))
    # Only the calls past the burst threshold, not the off-hours ones: a night-shift worker's
    # first baseline must still learn their hours.
    assert flagged == set(range(20, 25))


# --- Building from the dashboard -------------------------------------------------------------------

def test_build_needs_the_admin_token_and_a_valid_window(client):
    assert build(client, TODAY - timedelta(days=5), TODAY - timedelta(days=1), headers=INGEST).status_code == 401
    assert build(client, TODAY - timedelta(days=5), TODAY - timedelta(days=1), headers=VIEWER).status_code == 401
    res = build(client, TODAY - timedelta(days=5), TODAY)
    assert res.status_code == 400 and "before today" in res.get_json()["error"]
    res = build(client, TODAY - timedelta(days=1), TODAY - timedelta(days=5))
    assert res.status_code == 400 and "ends before it starts" in res.get_json()["error"]
    res = build(client, TODAY - timedelta(days=5), TODAY - timedelta(days=1))
    assert res.status_code == 400 and "no events stored" in res.get_json()["error"]
    res = client.post("/api/baseline/build", json={"start": "soon", "end": "later"}, headers=ADMIN)
    assert res.status_code == 400


def test_anomalies_left_out_resist_poisoning(client, tmp_path):
    clean = [TODAY - timedelta(days=d) for d in range(30, 20, -1)]
    poisoned = [TODAY - timedelta(days=d) for d in range(20, 10, -1)]
    client.post("/api/events", data=jsonl(*[r for d in clean for r in normal_day(d)]), headers=INGEST)
    first = build(client, clean[0], clean[-1]).get_json()
    assert (first["judged_against"], first["events_excluded"], first["sources_usable"]) == ("fixed_thresholds", 0, 1)

    # Ten days of 03:00 use, one call a day: below the off-hours alert's count of 2, so only
    # leaving out every call at an unusual hour keeps the baseline from learning it.
    client.post("/api/events", data=jsonl(*[r for d in poisoned for r in normal_day(d) + [at(d, 3)]]),
                headers=INGEST)
    rebuilt = build(client, clean[0], poisoned[-1]).get_json()
    assert (rebuilt["judged_against"], rebuilt["events"], rebuilt["events_excluded"]) == ("baseline", 70, 10)
    assert 3 not in stored_baseline(tmp_path)[SRC].usual_hours(0.01)

    # The same window with every record learns 03:00 as normal.
    everything = build(client, clean[0], poisoned[-1], exclude=False).get_json()
    assert everything["events_excluded"] == 0
    assert 3 in stored_baseline(tmp_path)[SRC].usual_hours(0.01)


def test_the_page_says_where_the_baseline_came_from(client):
    days = [TODAY - timedelta(days=d) for d in range(10, 0, -1)]
    client.post("/api/events", data=jsonl(*[r for d in days for r in normal_day(d)]), headers=INGEST)
    build(client, days[0], days[-1])
    model = client.get("/api/summary", headers=VIEWER).get_json()["model"]
    assert model["baseline"]["sources"] == 1
    assert model["baseline"]["built"]["trigger"] == "manual"
    assert model["baseline"]["built"]["start"] == days[0].isoformat()

    # Uploading a file replaces it, and the page no longer claims it was built here.
    body = json.dumps({"version": 1, "timezone": "UTC", "sources": {}})
    assert client.put("/api/baseline", data=body, headers=ADMIN).status_code == 200
    assert client.get("/api/summary", headers=VIEWER).get_json()["model"]["baseline"]["built"] is None


# --- Schedule ----------------------------------------------------------------------------------------

def schedule(client, value, days=28, exclude="EXCLUDE"):
    res = client.put("/api/settings", json={"baseline_schedule": value, "baseline_training_days": days,
                                            "baseline_exclude_anomalies": exclude}, headers=ADMIN)
    assert res.status_code == 200


def test_scheduled_rebuild_uses_the_last_full_days(client):
    days = [TODAY - timedelta(days=d) for d in range(10, 0, -1)]
    client.post("/api/events", data=jsonl(*[r for d in days for r in normal_day(d)]), headers=INGEST)
    assert client.get("/api/summary", headers=VIEWER).get_json()["model"]["baseline"] is None  # off by default

    schedule(client, "DAILY", days=14)
    data = client.get("/api/summary", headers=VIEWER).get_json()
    built = data["model"]["baseline"]["built"]
    assert built["trigger"] == "scheduled" and built["exclude_anomalies"]
    assert (built["start"], built["end"]) == ((TODAY - timedelta(days=14)).isoformat(),
                                              (TODAY - timedelta(days=1)).isoformat())
    assert data["baseline_schedule"]["sources"] == 1

    # Not due again until a day has passed.
    again = client.get("/api/summary", headers=VIEWER).get_json()
    assert again["model"]["baseline"]["built"]["built_at"] == built["built_at"]


def test_a_failed_scheduled_rebuild_is_recorded_not_retried(client):
    schedule(client, "WEEKLY")
    first = client.get("/api/summary", headers=VIEWER).get_json()["baseline_schedule"]
    assert "no events stored" in first["error"]
    assert client.get("/api/summary", headers=VIEWER).get_json()["baseline_schedule"] == first


def test_schedule_settings_are_checked(client):
    assert client.put("/api/settings", json={"baseline_schedule": "HOURLY"}, headers=ADMIN).status_code == 400
    assert client.put("/api/settings", json={"baseline_training_days": 3}, headers=ADMIN).status_code == 400
