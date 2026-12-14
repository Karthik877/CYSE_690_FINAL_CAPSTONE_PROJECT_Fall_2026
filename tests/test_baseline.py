from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from sensor.analytics import BehaviorAnalyzer
from sensor.baseline import (
    MetricStats,
    build_baselines,
    compute_day_features,
    load_baselines,
    save_baselines,
)
from sensor.detector import ApiCallEvent
from sensor.flows import FlowRecord

UTC = ZoneInfo("UTC")
IP = "10.0.0.5"
MB = 1024 * 1024


def event(when, provider="openai", src_ip=IP):
    return ApiCallEvent(
        timestamp=when.isoformat(),
        src_ip=src_ip,
        dst_ip="1.2.3.4",
        dst_port=443,
        hostname=f"api.{provider}.com",
        provider=provider,
        usage_type="api",
        detection_method="tls_sni",
        packet_bytes=500,
    )


def flow(when, bytes_up=10_000, bytes_down=50_000, provider="openai", src_ip=IP):
    return FlowRecord(
        start=when.isoformat(),
        end=(when + timedelta(seconds=5)).isoformat(),
        src_ip=src_ip,
        dst_ip="1.2.3.4",
        dst_port=443,
        protocol="tcp",
        hostname=f"api.{provider}.com",
        provider=provider,
        usage_type="api",
        bytes_up=bytes_up,
        bytes_down=bytes_down,
        packets=20,
    )


def workday(day, calls=10, start_hour=9, provider="openai", bytes_up=10_000, src_ip=IP):
    """calls spread evenly over an 8 hour day, one flow per call."""
    base = datetime(day.year, day.month, day.day, start_hour, tzinfo=timezone.utc)
    step = timedelta(minutes=480 / calls)
    times = [base + i * step for i in range(calls)]
    return (
        [event(t, provider, src_ip) for t in times],
        [flow(t, bytes_up=bytes_up, provider=provider, src_ip=src_ip) for t in times],
    )


def history(days=10, **kwargs):
    events, flows = [], []
    for i in range(days):
        e, f = workday(date(2026, 9, 1) + timedelta(days=i), **kwargs)
        events += e
        flows += f
    return events, flows


def analyzer_for(events, flows, **kwargs):
    baselines = build_baselines(events, flows, tz=UTC)
    return BehaviorAnalyzer(timezone="UTC", baselines=baselines, **kwargs)


TODAY = date(2026, 9, 20)


def test_day_features_group_by_user_and_local_day():
    # 02:00 UTC on Sep 18 is still Sep 17 in New York.
    events = [
        event(datetime(2026, 9, 18, 2, tzinfo=timezone.utc)),
        event(datetime(2026, 9, 18, 15, tzinfo=timezone.utc)),
    ]

    days = compute_day_features(events, tz=ZoneInfo("America/New_York"))

    assert sorted(day for _, day in days) == [date(2026, 9, 17), date(2026, 9, 18)]


def test_provider_switches_and_rate():
    t = datetime(2026, 9, 18, 12, tzinfo=timezone.utc)
    providers = ["openai", "openai", "anthropic", "openai", "google"]
    events = [event(t + timedelta(minutes=i), p) for i, p in enumerate(providers)]

    feat = next(iter(compute_day_features(events).values()))

    assert feat.provider_switches == 3
    assert feat.switch_rate == pytest.approx(3 / 4)


def test_robust_z_uses_min_scale_for_consistent_users():
    stats = MetricStats.from_values([10, 10, 10, 10])

    assert stats.mad == 0
    assert stats.robust_z(14, min_scale=2) == 2


def test_baseline_counts_only_active_days():
    events, flows = history(days=5)

    baseline = build_baselines(events, flows, tz=UTC)[IP]

    assert baseline.active_days == 5
    assert baseline.metrics["calls"].median == 10
    assert baseline.provider_counts == {"openai": 50}
    assert baseline.flow_days == 5


def test_baselines_round_trip_through_json(tmp_path):
    events, flows = history(days=5)
    baselines = build_baselines(events, flows, tz=UTC)
    path = tmp_path / "baselines.json"

    save_baselines(baselines, path, "UTC")
    loaded, tz = load_baselines(path)

    assert tz == "UTC"
    assert loaded[IP] == baselines[IP]


def test_heavy_but_consistent_user_is_not_flagged():
    # 40 calls a day is heavy, but it's this user's normal.
    events, flows = history(calls=40)
    today_events, today_flows = workday(TODAY, calls=42)

    result = analyzer_for(events, flows).analyze(today_events, today_flows)[0]

    assert result.baseline_status == "baseline"
    assert result.signals == []
    assert result.risk_score == 0


def test_call_volume_spike_is_flagged():
    events, flows = history(calls=10)
    today_events, today_flows = workday(TODAY, calls=45)

    result = analyzer_for(events, flows).analyze(today_events, today_flows)[0]

    assert result.signals == ["usage_increase"]
    assert result.severity == "MEDIUM"
    assert any("LLM calls: 45 vs. typical 10" in r for r in result.reasons)


def test_upload_volume_spike_is_flagged_as_token_usage():
    events, flows = history(calls=10, bytes_up=10_000)
    today_events, today_flows = workday(TODAY, calls=10, bytes_up=500_000)

    result = analyzer_for(events, flows).analyze(today_events, today_flows)[0]

    assert result.signals == ["usage_increase"]
    assert any(r.startswith("Bytes uploaded") for r in result.reasons)


def test_byte_metrics_skipped_without_flow_data():
    events, flows = history(calls=10)
    today_events, _ = workday(TODAY, calls=10)

    result = analyzer_for(events, flows).analyze(today_events, [])[0]

    assert result.signals == []


def test_night_shift_user_is_normal_at_night():
    events, flows = history(start_hour=0)
    today_events, today_flows = workday(TODAY, start_hour=0)

    result = analyzer_for(events, flows).analyze(today_events, today_flows)[0]

    # Fixed working hours would call every one of these calls after-hours.
    assert result.after_hours_calls == 10
    assert result.unusual_hour_calls == 0
    assert "off_hours" not in result.signals


def test_calls_at_unusual_hours_for_this_user_are_flagged():
    events, flows = history(start_hour=9)
    night = datetime(TODAY.year, TODAY.month, TODAY.day, 2, tzinfo=timezone.utc)
    today_events = [event(night + timedelta(minutes=5 * i)) for i in range(4)]

    result = analyzer_for(events, flows).analyze(today_events)[0]

    assert result.signals == ["off_hours"]
    assert result.unusual_hour_calls == 4
    assert result.severity == "LOW"


def test_one_stray_call_near_usual_hours_is_not_flagged():
    events, flows = history(start_hour=9)
    # 08:30 is inside the one hour tolerance around this user's usual 09:00 start.
    early = datetime(TODAY.year, TODAY.month, TODAY.day, 8, 30, tzinfo=timezone.utc)
    today_events, today_flows = workday(TODAY)

    result = analyzer_for(events, flows).analyze([event(early), *today_events], today_flows)[0]

    assert "off_hours" not in result.signals


def test_new_provider_is_flagged():
    events, flows = history(provider="openai")
    today_events, today_flows = workday(TODAY, provider="openai")
    today_events.append(event(datetime(2026, 9, 20, 12, tzinfo=timezone.utc), "deepseek"))

    result = analyzer_for(events, flows).analyze(today_events, today_flows)[0]

    assert result.signals == ["provider_switching"]
    assert any("deepseek" in r for r in result.reasons)


def test_volume_burst_for_mixed_provider_user_is_not_switching():
    # A user who normally alternates between two providers, then triples their volume.
    events = []
    for i in range(10):
        day = datetime(2026, 9, 1, 9, tzinfo=timezone.utc) + timedelta(days=i)
        events += [event(day + timedelta(minutes=20 * j), ["openai", "anthropic"][j % 4 == 0]) for j in range(20)]
    burst_start = datetime(2026, 9, 20, 9, tzinfo=timezone.utc)
    today = [event(burst_start + timedelta(minutes=7 * j), ["openai", "anthropic"][j % 4 == 0]) for j in range(60)]

    result = analyzer_for(events, []).analyze(today)[0]

    assert result.provider_switches > 20
    assert "provider_switching" not in result.signals
    assert "usage_increase" in result.signals


def test_rapid_provider_hopping_is_flagged():
    events = []
    for i in range(10):
        day = datetime(2026, 9, 1, 9, tzinfo=timezone.utc) + timedelta(days=i)
        events += [event(day + timedelta(minutes=20 * j), ["openai", "anthropic"][j % 5 == 0]) for j in range(20)]
    start = datetime(2026, 9, 20, 9, tzinfo=timezone.utc)
    today = [event(start + timedelta(minutes=20 * j), ["openai", "anthropic"][j % 2]) for j in range(20)]

    result = analyzer_for(events, []).analyze(today)[0]

    assert result.signals == ["provider_switching"]
    assert any(r.startswith("Provider switch rate") for r in result.reasons)


def test_short_history_falls_back_to_fixed_thresholds():
    events, flows = history(days=3)
    night = datetime(TODAY.year, TODAY.month, TODAY.day, 23, tzinfo=timezone.utc)

    result = analyzer_for(events, flows).analyze([event(night)])[0]

    assert result.baseline_status == "cold_start"
    assert result.baseline_days == 3
    assert result.signals == ["off_hours"]


def test_each_source_ip_has_its_own_baseline():
    events, flows = history(src_ip="10.0.0.5")
    analyzer = analyzer_for(events, flows)
    known, _ = workday(TODAY, src_ip="10.0.0.5")
    unknown, _ = workday(TODAY, src_ip="10.0.0.99")

    results = {r.src_ip: r for r in analyzer.analyze(known + unknown)}

    assert results["10.0.0.5"].baseline_status == "baseline"
    assert results["10.0.0.99"].baseline_status == "cold_start"
