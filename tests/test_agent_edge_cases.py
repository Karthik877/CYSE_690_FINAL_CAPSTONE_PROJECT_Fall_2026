
"""Diagnostic edge-case tests for AI agent detection."""

from datetime import datetime, timedelta, timezone

from sensor.agent_detector import AgentDetector
from sensor.detector import ApiCallEvent


START = datetime(2026, 10, 21, 12, 0, tzinfo=timezone.utc)


def make_events(seconds, src_ip="10.0.0.5"):
    """Generate synthetic LLM connection observations."""
    return [
        ApiCallEvent(
            timestamp=(START + timedelta(seconds=second)).isoformat(),
            src_ip=src_ip,
            dst_ip="1.2.3.4",
            dst_port=443,
            hostname="api.openai.com",
            provider="openai",
            usage_type="api",
            detection_method="tls_sni",
            packet_bytes=500,
        )
        for second in seconds
    ]


def analyze(seconds, src_ip="10.0.0.5"):
    """Analyze one synthetic source."""
    return AgentDetector().analyze(
        make_events(seconds, src_ip)
    )[0]


def test_human_frequent_requests():
    seconds = [
        0, 3, 7, 12, 17, 23,
        29, 35, 42, 49, 57, 65,
    ]

    result = analyze(seconds)

    print(
        "\nFrequent human requests:",
        result.score,
        result.signals,
    )

    assert result.score >= 0


def test_automated_random_delays():
    seconds = [
        0, 7, 21, 48, 91, 155,
        248, 379, 557, 790, 1090, 1470,
    ]

    result = analyze(seconds)

    print(
        "\nAutomation with random delays:",
        result.score,
        result.signals,
    )

    assert result.score >= 0


def test_human_long_work_session():
    seconds = [
        0, 600, 1800, 3600,
        5400, 7200, 9000, 10800,
    ]

    result = analyze(seconds)

    print(
        "\nLong human work session:",
        result.score,
        result.signals,
    )

    assert "sustained_activity" not in result.signals
    assert not result.agent_likely


def test_agent_irregular_bursts():
    seconds = [
        0, 2, 5, 8, 12,
        600, 603, 607, 611, 616,
        1500, 1503, 1507, 1512, 1518,
    ]

    result = analyze(seconds)

    print(
        "\nAgent with irregular bursts:",
        result.score,
        result.signals,
    )

    assert result.score >= 0


def test_shared_source_ip():
    user_a = make_events(
        [0, 10, 20, 30, 40, 50],
        src_ip="10.0.0.50",
    )

    user_b = make_events(
        [5, 15, 25, 35, 45, 55],
        src_ip="10.0.0.50",
    )

    result = AgentDetector().analyze(user_a + user_b)[0]

    print(
        "\nShared IP:",
        result.score,
        result.signals,
    )

    assert result.event_count == 12
