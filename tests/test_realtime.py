from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from sensor import cli
from sensor.analytics import BehaviorAnalyzer
from sensor.baseline import build_baselines, max_sum_in_window
from sensor.detector import ApiCallEvent
from sensor.flows import FlowRecord
from sensor.policy import ProviderPolicy
from sensor.realtime import RealtimeScorer, binomial_tail, replay
from sensor.records import read_records

IP = "10.0.0.5"
UTC = ZoneInfo("UTC")
DAY = datetime(2026, 9, 20, tzinfo=timezone.utc)


def event(when, provider="openai", usage_type="api", src_ip=IP):
    return ApiCallEvent(
        timestamp=when.isoformat(),
        src_ip=src_ip,
        dst_ip="1.2.3.4",
        dst_port=443,
        hostname=f"api.{provider}.com",
        provider=provider,
        usage_type=usage_type,
        detection_method="tls_sni",
        packet_bytes=500,
    )


def flow(start, bytes_up=10_000, bytes_down=50_000, src_ip=IP, seconds=5):
    return FlowRecord(
        start=start.isoformat(),
        end=(start + timedelta(seconds=seconds)).isoformat(),
        src_ip=src_ip,
        dst_ip="1.2.3.4",
        dst_port=443,
        protocol="tcp",
        hostname="api.openai.com",
        provider="openai",
        usage_type="api",
        bytes_up=bytes_up,
        bytes_down=bytes_down,
        packets=20,
    )


def history(days=10, calls=10, providers=("openai",), bytes_up=10_000):
    """Calls spread over 9:00-17:00 UTC, cycling through providers."""
    events, flows = [], []
    for d in range(days):
        start = datetime(2026, 9, 1, 9, tzinfo=timezone.utc) + timedelta(days=d)
        for i in range(calls):
            t = start + timedelta(minutes=480 * i / calls)
            events.append(event(t, providers[i % len(providers)]))
            flows.append(flow(t, bytes_up=bytes_up))
    return events, flows


def scorer(events=None, flows=None, **kwargs):
    baselines = build_baselines(events or [], flows or [], tz=UTC) if events else {}
    return RealtimeScorer(BehaviorAnalyzer(timezone="UTC", baselines=baselines, **kwargs))


def at(hour, minute=0, day=0):
    return DAY + timedelta(days=day, hours=hour, minutes=minute)


def test_max_sum_in_window():
    t = DAY
    points = [(t, 5), (t + timedelta(minutes=30), 5), (t + timedelta(minutes=50), 5), (t + timedelta(minutes=200), 9)]

    assert max_sum_in_window(points, timedelta(minutes=60)) == 15


def test_binomial_tail():
    assert binomial_tail(4, 0, 0.3) == pytest.approx(1.0)
    assert binomial_tail(4, 4, 0.5) == pytest.approx(1 / 16)


def test_blocked_provider_alerts_on_first_event_once_per_day():
    s = scorer(policy=ProviderPolicy.from_dict({"blocked": ["deepseek"], "unlisted": "allow"}))

    first = s.process_event(event(at(10), "deepseek", "web"))
    again = s.process_event(event(at(11), "deepseek", "web"))
    next_day = s.process_event(event(at(10, day=1), "deepseek", "web"))

    assert [a.signal for a in first] == ["blocked_provider"]
    assert first[0].severity == "HIGH"
    assert first[0].timestamp == at(10).isoformat()
    assert again == []
    assert [a.signal for a in next_day] == ["blocked_provider"]


def test_never_used_provider_alerts_immediately():
    s = scorer(*history())

    alerts = s.process_event(event(at(10), "mistral"))

    assert [a.signal for a in alerts] == ["provider_switching"]
    assert "mistral" in alerts[0].reason


def test_unusual_hour_needs_two_calls_and_alerts_once():
    s = scorer(*history())

    assert s.process_event(event(at(2))) == []
    second = s.process_event(event(at(2, 10)))
    third = s.process_event(event(at(3)))

    assert [a.signal for a in second] == ["off_hours"]
    assert third == []


def test_burst_alerts_once_per_episode_even_across_midnight():
    s = scorer(*history(calls=10))
    burst_start = at(23, 0) - timedelta(minutes=30)
    alerts = []
    for i in range(40):
        alerts += s.process_event(event(burst_start + timedelta(minutes=i)))
    window_alerts = [a for a in alerts if "last 60 minutes" in a.reason]

    assert len(window_alerts) == 1
    assert window_alerts[0].timestamp < at(23, 0).isoformat()


def test_burst_alerts_again_after_the_window_recovers():
    s = scorer(*history(calls=10))

    def burst(start):
        out = []
        for i in range(30):
            out += s.process_event(event(start + timedelta(minutes=i)))
        return [a for a in out if "last 60 minutes" in a.reason]

    assert len(burst(at(9))) == 1
    s.process_event(event(at(12)))  # a quiet window ends the episode
    assert len(burst(at(14))) == 1


def test_calls_so_far_today_alert_when_today_exceeds_a_normal_day():
    s = scorer(*history(calls=10))
    alerts = []
    for i in range(40):
        alerts += s.process_event(event(at(9) + timedelta(minutes=10 * i)))

    assert any(a.reason.startswith("LLM calls so far today") for a in alerts)


def test_ordinary_two_provider_mix_does_not_alert_on_switching():
    # Normally alternates between two providers about a quarter of the time.
    s = scorer(*history(calls=40, providers=("openai", "openai", "openai", "anthropic")))
    pattern = ["openai", "openai", "openai", "anthropic"] * 10
    alerts = []
    for i, provider in enumerate(pattern):
        alerts += s.process_event(event(at(9) + timedelta(minutes=12 * i), provider))

    assert [a for a in alerts if a.signal == "provider_switching"] == []


def test_rapid_provider_hopping_alerts():
    # Normally sticks with one provider, switching on about a quarter of calls.
    s = scorer(*history(calls=40, providers=("openai",) * 7 + ("anthropic",)))
    alerts = []
    for i in range(12):
        alerts += s.process_event(event(at(10) + timedelta(minutes=3 * i), ["openai", "anthropic"][i % 2]))

    assert any(a.reason.startswith("Provider switch rate in the last 60 minutes") for a in alerts)


def test_large_upload_in_one_window_alerts():
    s = scorer(*history(calls=10, bytes_up=10_000))
    alerts = []
    for i in range(4):
        alerts += s.process_flow(flow(at(10) + timedelta(minutes=5 * i), bytes_up=2_000_000))

    assert any(a.reason.startswith("Bytes uploaded in the last 60 minutes") for a in alerts)


def test_late_flow_from_previous_day_does_not_reset_today():
    s = scorer(*history(calls=10, bytes_up=10_000))
    s.process_event(event(at(0, 30, day=1)))
    s.process_flow(flow(at(1, day=1), bytes_up=900_000))

    late = s.process_flow(flow(at(23), bytes_up=5_000_000))
    alerts = s.process_flow(flow(at(2, day=1), bytes_up=900_000))

    assert late == []
    assert any(a.reason.startswith("Bytes uploaded so far today") for a in alerts)


def test_cold_start_uses_fixed_thresholds():
    s = scorer()

    off = s.process_event(event(at(23)))
    busy = []
    for i in range(25):
        busy += s.process_event(event(at(10, day=1) + timedelta(minutes=i)))

    assert [a.signal for a in off] == ["off_hours"]
    assert off[0].baseline_status == "cold_start"
    assert [a.signal for a in busy] == ["usage_increase"]


def test_replay_orders_flows_by_end_time():
    s = scorer(*history(calls=10, bytes_up=10_000))
    long_flow = flow(at(10), bytes_up=3_000_000, seconds=3600)

    alerts = replay([event(at(10, 30))], [long_flow], s)

    assert alerts and alerts[0].timestamp == (at(10) + timedelta(hours=1)).isoformat()


def test_alerts_are_skipped_when_reading_records(tmp_path):
    s = scorer(policy=ProviderPolicy.from_dict({"blocked": ["deepseek"]}))
    alert = s.process_event(event(at(10), "deepseek", "web"))[0]
    path = tmp_path / "out.jsonl"
    path.write_text(
        "\n".join(__import__("json").dumps(r.to_dict()) for r in (event(at(10)), alert)) + "\n",
        encoding="utf-8",
    )

    events, flows = read_records(path)

    assert alert.to_dict()["record"] == "alert"
    assert len(events) == 1 and flows == []


def test_live_capture_writes_and_prints_alerts(tmp_path, monkeypatch, capsys):
    policy_file = tmp_path / "policy.json"
    policy_file.write_text('{"blocked": ["deepseek"], "unlisted": "allow"}', encoding="utf-8")
    out = tmp_path / "live.jsonl"

    def fake_capture(iface, on_event, packet_count, dedup_window, flows, on_flow, confirm_dns):
        on_event(event(at(10), "deepseek", "web"))
        on_flow(flow(at(10)))

    monkeypatch.setattr(cli, "live_capture", fake_capture)
    cli.main(["--iface", "eth0", "--policy", str(policy_file), "--timezone", "UTC", "--output", str(out)])

    kinds = [__import__("json").loads(line).get("record", "event") for line in out.read_text().splitlines()]
    assert kinds == ["event", "alert", "flow"]
    assert "blocked_provider" in capsys.readouterr().err


MB = 1024 * 1024


def chat_flow(start, mb, provider="openai"):
    from dataclasses import replace
    return replace(flow(start, bytes_up=int(mb * MB)), provider=provider, usage_type="web", hostname="chatgpt.com")


def test_upload_limit_alerts_once_per_day_without_a_baseline():
    scorer = RealtimeScorer(BehaviorAnalyzer(timezone="UTC", upload_limits={"web": 10 * MB}))
    t = DAY.replace(hour=10)
    alerts = replay([event(t, usage_type="web")],
                    [chat_flow(t, 6), chat_flow(t + timedelta(minutes=5), 5), chat_flow(t + timedelta(minutes=9), 5)],
                    scorer)
    limit = [a for a in alerts if a.signal == "upload_limit"]
    assert len(limit) == 1
    assert limit[0].severity == "HIGH" and limit[0].baseline_status == "cold_start"
    assert "11.0 MB uploaded to browser chat sites so far today (daily limit 10.0 MB)" in limit[0].reason
    # API uploads have their own limit, which isn't set.
    assert not [a for a in replay([], [flow(t, bytes_up=50 * MB)], RealtimeScorer(scorer.analyzer))
                if a.signal == "upload_limit"]


def test_upload_limit_resets_each_day():
    scorer = RealtimeScorer(BehaviorAnalyzer(timezone="UTC", upload_limits={"web": 10 * MB}))
    flows = [chat_flow(DAY.replace(hour=10), 8), chat_flow(DAY.replace(hour=11), 8),
             chat_flow(DAY.replace(hour=10) + timedelta(days=1), 8)]
    alerts = [a for a in replay([], flows, scorer) if a.signal == "upload_limit"]
    assert [a.timestamp[:10] for a in alerts] == ["2026-09-20"]


def test_daily_upload_limit_names_the_providers():
    analyzer = BehaviorAnalyzer(timezone="UTC", upload_limits={"web": 10 * MB, "api": 0})
    t = DAY.replace(hour=10)
    results = analyzer.analyze([event(t, usage_type="web")],
                               [chat_flow(t, 7), chat_flow(t, 4, provider="anthropic"), flow(t, bytes_up=40 * MB)])
    r = results[0]
    assert "upload_limit" in r.signals and r.severity == "HIGH"
    assert "11.0 MB uploaded to browser chat sites (daily limit 10.0 MB): openai 7.0 MB, anthropic 4.0 MB" in r.reasons


def test_no_upload_limit_by_default():
    t = DAY.replace(hour=10)
    r = BehaviorAnalyzer(timezone="UTC").analyze([event(t)], [chat_flow(t, 500)])[0]
    assert "upload_limit" not in r.signals


def test_signal_severity_can_be_changed():
    t = DAY.replace(hour=3)  # outside working hours, no baseline
    default = BehaviorAnalyzer(timezone="UTC")
    raised = BehaviorAnalyzer(timezone="UTC", signal_points={"off_hours": 70})
    assert default.analyze([event(t)])[0].severity == "LOW"
    assert raised.analyze([event(t)])[0].severity == "HIGH"
    assert [a.severity for a in replay([event(t)], [], RealtimeScorer(raised)) if a.signal == "off_hours"] == ["HIGH"]
