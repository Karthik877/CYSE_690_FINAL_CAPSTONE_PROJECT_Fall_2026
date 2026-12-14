
"""Scenario-based tests for experimental AI agent detection."""

from datetime import datetime, timedelta, timezone

import pytest

from sensor.agent_detector import AgentDetector
from sensor.detector import ApiCallEvent


START = datetime(2026, 10, 21, 12, 0, tzinfo=timezone.utc)


def make_events(seconds, src_ip="10.0.0.5", method="tls_sni"):
    """Generate synthetic LLM network observations."""
    return [
        ApiCallEvent(
            timestamp=(START + timedelta(seconds=second)).isoformat(),
            src_ip=src_ip,
            dst_ip="1.2.3.4",
            dst_port=443,
            hostname="api.openai.com",
            provider="openai",
            usage_type="api",
            detection_method=method,
            packet_bytes=500,
        )
        for second in seconds
    ]


@pytest.mark.parametrize("interval", [5, 10, 30])
def test_regular_automated_requests(interval):
    events = make_events([i * interval for i in range(12)])
    result = AgentDetector().analyze(events)[0]

    assert "regular_timing" in result.signals
    assert result.score >= 40


def test_rapid_automated_burst():
    events = make_events([i * 2 for i in range(15)])
    result = AgentDetector().analyze(events)[0]

    assert "high_frequency_burst" in result.signals
    assert result.agent_likely


def test_sustained_automated_activity():
    events = make_events([i * 300 for i in range(12)])
    result = AgentDetector().analyze(events)[0]

    assert "sustained_activity" in result.signals
    assert "regular_timing" in result.signals
    assert result.agent_likely


def test_normal_human_activity():
    events = make_events([0, 120, 450, 900, 1800, 3600])
    result = AgentDetector().analyze(events)[0]

    assert not result.agent_likely
    assert result.score < 60


def test_human_activity_with_occasional_bursts():
    seconds = [
        0, 5, 10,
        900, 1200, 1800,
        2400, 3600,
    ]

    result = AgentDetector().analyze(make_events(seconds))[0]

    assert not result.agent_likely


def test_multiple_source_ips():
    automated = make_events(
        [i * 5 for i in range(12)],
        src_ip="10.0.0.10",
    )

    human = make_events(
        [0, 120, 450, 900, 1800, 3600],
        src_ip="10.0.0.20",
    )

    results = AgentDetector().analyze(automated + human)
    by_ip = {result.src_ip: result for result in results}

    assert len(results) == 2
    assert by_ip["10.0.0.10"].agent_likely
    assert not by_ip["10.0.0.20"].agent_likely


def test_dns_events_do_not_inflate_connection_bursts():
    connections = make_events(
        [i * 30 for i in range(6)],
        method="tls_sni",
    )

    dns_events = make_events(
        [i for i in range(30)],
        method="dns_query",
    )

    result = AgentDetector().analyze(connections + dns_events)[0]

    assert "high_frequency_burst" not in result.signals
    assert result.event_count == 36
