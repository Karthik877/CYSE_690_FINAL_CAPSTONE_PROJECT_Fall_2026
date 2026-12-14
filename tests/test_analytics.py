from sensor.analytics import BehaviorAnalyzer
from sensor.detector import ApiCallEvent


def make_event(
    src_ip="10.0.0.5",
    provider="openai",
    timestamp="2026-09-17T12:00:00+00:00",
):
    """Create a test ApiCallEvent."""

    return ApiCallEvent(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip="1.2.3.4",
        dst_port=443,
        hostname=f"api.{provider}.com",
        provider=provider,
        usage_type="api",
        detection_method="tls_sni",
        packet_bytes=500,
    )


def test_normal_behavior():
    analyzer = BehaviorAnalyzer(
        timezone="UTC"
    )

    events = [
        make_event(
            timestamp="2026-09-17T10:00:00+00:00"
        ),
        make_event(
            timestamp="2026-09-17T11:00:00+00:00"
        ),
        make_event(
            timestamp="2026-09-17T12:00:00+00:00"
        ),
    ]

    result = analyzer.analyze(events)[0]

    assert result.total_calls == 3
    assert result.risk_score == 0
    assert result.severity == "LOW"


def test_high_usage_within_time_window():
    analyzer = BehaviorAnalyzer(
        high_usage_threshold=5,
        usage_window_minutes=60,
        timezone="UTC",
    )

    events = [
        make_event(
            timestamp="2026-09-17T12:00:00+00:00"
        ),
        make_event(
            timestamp="2026-09-17T12:05:00+00:00"
        ),
        make_event(
            timestamp="2026-09-17T12:10:00+00:00"
        ),
        make_event(
            timestamp="2026-09-17T12:15:00+00:00"
        ),
        make_event(
            timestamp="2026-09-17T12:20:00+00:00"
        ),
        make_event(
            timestamp="2026-09-17T12:25:00+00:00"
        ),
    ]

    result = analyzer.analyze(events)[0]

    assert result.total_calls == 6
    assert result.max_calls_in_window == 6
    assert result.risk_score == 40
    assert result.severity == "MEDIUM"


def test_calls_outside_window_do_not_trigger_high_usage():
    analyzer = BehaviorAnalyzer(
        high_usage_threshold=2,
        usage_window_minutes=60,
        timezone="UTC",
    )

    events = [
        make_event(
            timestamp="2026-09-17T09:00:00+00:00"
        ),
        make_event(
            timestamp="2026-09-17T11:00:00+00:00"
        ),
        make_event(
            timestamp="2026-09-17T13:00:00+00:00"
        ),
    ]

    result = analyzer.analyze(events)[0]

    assert result.total_calls == 3
    assert result.max_calls_in_window == 1
    assert result.risk_score == 0


def test_after_hours_activity():
    analyzer = BehaviorAnalyzer(
        timezone="UTC"
    )

    events = [
        make_event(
            timestamp="2026-09-17T23:00:00+00:00"
        ),
        make_event(
            timestamp="2026-09-17T23:15:00+00:00"
        ),
    ]

    result = analyzer.analyze(events)[0]

    assert result.after_hours_calls == 2
    assert result.risk_score == 30


def test_timezone_conversion():
    analyzer = BehaviorAnalyzer(
        timezone="America/New_York"
    )

    # 21:15 UTC is 17:15 Eastern during daylight saving time.
    events = [
        make_event(
            timestamp="2026-09-18T21:15:00+00:00"
        )
    ]

    result = analyzer.analyze(events)[0]

    assert result.after_hours_calls == 0
    assert result.risk_score == 0


def test_provider_switching():
    analyzer = BehaviorAnalyzer(
        provider_threshold=2,
        timezone="UTC",
    )

    events = [
        make_event(
            provider="openai",
            timestamp="2026-09-17T12:00:00+00:00",
        ),
        make_event(
            provider="anthropic",
            timestamp="2026-09-17T12:05:00+00:00",
        ),
        make_event(
            provider="openai",
            timestamp="2026-09-17T12:10:00+00:00",
        ),
        make_event(
            provider="google",
            timestamp="2026-09-17T12:15:00+00:00",
        ),
    ]

    result = analyzer.analyze(events)[0]

    assert result.provider_switches == 3
    assert "provider_switching" in result.signals
    assert result.risk_score == 30


def test_alternating_between_two_providers_is_not_switching():
    analyzer = BehaviorAnalyzer(
        provider_threshold=2,
        timezone="UTC",
    )

    events = [
        make_event(
            provider="openai",
            timestamp="2026-09-17T12:00:00+00:00",
        ),
        make_event(
            provider="anthropic",
            timestamp="2026-09-17T12:05:00+00:00",
        ),
        make_event(
            provider="openai",
            timestamp="2026-09-17T12:10:00+00:00",
        ),
        make_event(
            provider="anthropic",
            timestamp="2026-09-17T12:15:00+00:00",
        ),
    ]

    result = analyzer.analyze(events)[0]

    assert result.provider_switches == 3
    assert "provider_switching" not in result.signals
    assert result.risk_score == 0


def test_multiple_providers_without_frequent_switching():
    analyzer = BehaviorAnalyzer(
        provider_threshold=2,
        timezone="UTC",
    )

    events = [
        make_event(
            provider="openai",
            timestamp="2026-09-17T12:00:00+00:00",
        ),
        make_event(
            provider="openai",
            timestamp="2026-09-17T12:05:00+00:00",
        ),
        make_event(
            provider="openai",
            timestamp="2026-09-17T12:10:00+00:00",
        ),
        make_event(
            provider="anthropic",
            timestamp="2026-09-17T12:15:00+00:00",
        ),
        make_event(
            provider="anthropic",
            timestamp="2026-09-17T12:20:00+00:00",
        ),
    ]

    result = analyzer.analyze(events)[0]

    assert result.provider_switches == 1
    assert "provider_switching" not in result.signals
    assert result.risk_score == 0


def test_multiple_unique_providers_do_not_automatically_trigger_switching():
    analyzer = BehaviorAnalyzer(
        provider_threshold=2,
        timezone="UTC",
    )

    events = [
        make_event(
            provider="openai",
            timestamp="2026-09-17T12:00:00+00:00",
        ),
        make_event(
            provider="openai",
            timestamp="2026-09-17T12:05:00+00:00",
        ),
        make_event(
            provider="anthropic",
            timestamp="2026-09-17T12:10:00+00:00",
        ),
        make_event(
            provider="anthropic",
            timestamp="2026-09-17T12:15:00+00:00",
        ),
        make_event(
            provider="google",
            timestamp="2026-09-17T12:20:00+00:00",
        ),
        make_event(
            provider="google",
            timestamp="2026-09-17T12:25:00+00:00",
        ),
    ]

    result = analyzer.analyze(events)[0]

    assert result.provider_switches == 2
    assert "provider_switching" not in result.signals


def test_suspicious_behavior_is_high_risk():
    analyzer = BehaviorAnalyzer(
        high_usage_threshold=5,
        usage_window_minutes=60,
        provider_threshold=2,
        timezone="UTC",
    )

    providers = [
        "openai",
        "anthropic",
        "google",
        "openai",
        "anthropic",
        "google",
    ]

    timestamps = [
        "2026-09-17T23:00:00+00:00",
        "2026-09-17T23:05:00+00:00",
        "2026-09-17T23:10:00+00:00",
        "2026-09-17T23:15:00+00:00",
        "2026-09-17T23:20:00+00:00",
        "2026-09-17T23:25:00+00:00",
    ]

    events = [
        make_event(
            provider=provider,
            timestamp=timestamp,
        )
        for provider, timestamp in zip(
            providers,
            timestamps,
        )
    ]

    result = analyzer.analyze(events)[0]

    assert result.max_calls_in_window == 6
    assert result.provider_switches == 5
    assert result.risk_score == 100
    assert result.severity == "HIGH"


def test_different_ips_are_analyzed_separately():
    analyzer = BehaviorAnalyzer(
        timezone="UTC"
    )

    events = [
        make_event(src_ip="10.0.0.5"),
        make_event(src_ip="10.0.0.6"),
    ]

    results = analyzer.analyze(events)

    assert len(results) == 2

    ips = {
        result.src_ip
        for result in results
    }

    assert ips == {
        "10.0.0.5",
        "10.0.0.6",
    }