"""Builds per-user baselines from the events and flows the dashboard has stored.

The same baselines the CLI's --build-baseline writes, from a training window an
admin picks: whole local days, from a start date to an end date. With anomalies
left out, every event and flow that raised or kept going a real-time alert,
scored against the current baseline and provider policy, is dropped before the
baseline is built (sensor/realtime.py, anomalous_records). Only those records
go, not their whole day, so the rest of a person's normal use still counts.
That makes it harder to poison a baseline by building it over misuse, and with
scheduled rebuilds each new baseline is checked against the one before it.

A schedule rebuilds daily or weekly over the last N full days, ending yesterday.
"""

from __future__ import annotations

import json
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from dashboard.storage import SQLiteStore
from sensor.analytics import BehaviorAnalyzer
from sensor.baseline import BASELINE_FORMAT_VERSION, build_baselines
from sensor.realtime import anomalous_records

BUILD_CONFIG = "baseline_build"
SCHEDULE_CONFIG = "baseline_schedule_last"
SCHEDULE_INTERVALS = {"DAILY": timedelta(days=1), "WEEKLY": timedelta(days=7)}
MAX_TRAINING_DAYS = 365


class BuildError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def recent_window(today: date, days: int) -> tuple[date, date]:
    """The last `days` full days before today."""
    return today - timedelta(days=days), today - timedelta(days=1)


def build(store: SQLiteStore, analyzer: BehaviorAnalyzer, tz_name: str, start: date, end: date,
          exclude_anomalies: bool, trigger: str) -> dict:
    """Build baselines from stored records between start and end (local dates, inclusive) and save them."""
    if end < start:
        raise BuildError("the training window ends before it starts")
    if (end - start).days + 1 > MAX_TRAINING_DAYS:
        raise BuildError(f"the training window can be at most {MAX_TRAINING_DAYS} days")
    tz = ZoneInfo(tz_name)
    lower = datetime.combine(start, time.min, tz)
    upper = datetime.combine(end + timedelta(days=1), time.min, tz)
    events = store.load(lower, upper)
    flows = store.load_flows(lower, upper)
    if not events:
        raise BuildError(f"no events stored from {start} to {end}")

    excluded_events: set[int] = set()
    excluded_flows: set[int] = set()
    if exclude_anomalies:
        excluded_events, excluded_flows = anomalous_records(events, flows, analyzer)
    baselines = build_baselines(
        [e for i, e in enumerate(events) if i not in excluded_events],
        [f for i, f in enumerate(flows) if i not in excluded_flows],
        tz=tz,
    )
    store.put_config("baseline", json.dumps({
        "version": BASELINE_FORMAT_VERSION,
        "timezone": tz_name,
        "sources": {ip: b.to_dict() for ip, b in sorted(baselines.items())},
    }))
    info = {
        "built_at": _now(),
        "trigger": trigger,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "exclude_anomalies": exclude_anomalies,
        # Built against the baseline in use before this one, or fixed thresholds without one.
        "judged_against": "baseline" if analyzer.baselines else "fixed_thresholds",
        "events": len(events),
        "flows": len(flows),
        "events_excluded": len(excluded_events),
        "flows_excluded": len(excluded_flows),
        "sources": len(baselines),
        "sources_usable": sum(1 for b in baselines.values() if b.active_days >= analyzer.min_baseline_days),
    }
    store.put_config(BUILD_CONFIG, json.dumps(info))
    return info


def last_build(store: SQLiteStore) -> dict | None:
    stored = store.get_config(BUILD_CONFIG)
    return json.loads(stored[0]) if stored else None


def last_scheduled(store: SQLiteStore) -> dict | None:
    stored = store.get_config(SCHEDULE_CONFIG)
    return json.loads(stored[0]) if stored else None


def schedule_due(store: SQLiteStore, schedule: str, now: datetime) -> bool:
    interval = SCHEDULE_INTERVALS.get(schedule)
    if interval is None:
        return False
    last = last_scheduled(store)
    return last is None or now - datetime.fromisoformat(last["at"]) >= interval


def run_scheduled(store: SQLiteStore, analyzer: BehaviorAnalyzer, tz_name: str, days: int,
                  exclude_anomalies: bool) -> dict:
    """One scheduled rebuild over the last `days` full days. Records the attempt even if it fails,
    so a window with no data isn't retried on every request."""
    today = datetime.now(ZoneInfo(tz_name)).date()
    start, end = recent_window(today, days)
    record: dict = {"at": _now(), "start": start.isoformat(), "end": end.isoformat()}
    try:
        info = build(store, analyzer, tz_name, start, end, exclude_anomalies, "scheduled")
        record["sources"] = info["sources"]
    except BuildError as exc:
        record["error"] = str(exc)
    store.put_config(SCHEDULE_CONFIG, json.dumps(record))
    return record
