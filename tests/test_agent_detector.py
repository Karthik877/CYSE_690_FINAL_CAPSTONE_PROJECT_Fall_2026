
"""Tests for heuristic agent detection using existing sensor event schema."""

from datetime import datetime, timedelta, timezone

import pytest

from sensor.agent_detector import AgentDetector
from sensor.detector import ApiCallEvent
from sensor.flows import FlowRecord


def event(second: int, src_ip: str = "10.0.0.5", method: str = "tls_sni"):
    start = datetime(2026, 10, 21, 12, 0, tzinfo=timezone.utc)

    return ApiCallEvent(
        timestamp=(start + timedelta(seconds=second)).isoformat(),
        src_ip=src_ip,
        dst_ip="1.2.3.4",
        dst_port=443,
        hostname="api.openai.com",
        provider="openai",
        usage_type="api",
        detection_method=method,
        packet_bytes=500,
    )


def test_regular_burst_pattern():
    result = AgentDetector().analyze(
        [event(i * 5) for i in range(10)]
    )[0]

    assert "regular_timing" in result.signals
    assert "high_frequency_burst" in result.signals
    assert result.score == 75
    assert result.agent_likely


def test_too_few_events():
    result = AgentDetector().analyze(
        [event(0), event(5)]
    )[0]

    assert result.score == 0
    assert not result.agent_likely


def test_sustained_irregular_activity():
    seconds = [0, 70, 250, 480, 1000, 2000]

    result = AgentDetector().analyze(
        [event(s) for s in seconds]
    )[0]

    assert "sustained_activity" not in result.signals
    assert result.score == 0


def test_sources_separate():
    events = [event(i * 5) for i in range(10)]

    events += [
        event(0, "10.0.0.6"),
        event(300, "10.0.0.6"),
    ]

    results = AgentDetector().analyze(events)

    assert len(results) == 2
    assert results[0].agent_likely
    assert not results[1].agent_likely


def test_connection_events_preferred_to_dns():
    events = [event(i * 5) for i in range(6)]
    events += [
        event(i, method="dns_query")
        for i in range(30)
    ]

    result = AgentDetector().analyze(events)[0]

    assert result.event_count == 36
    assert "high_frequency_burst" not in result.signals
    assert "regular_timing" in result.signals


def test_duplicate_timestamps_not_regular():
    result = AgentDetector().analyze(
        [event(0) for _ in range(10)]
    )[0]

    assert "regular_timing" not in result.signals


def test_invalid_thresholds():
    with pytest.raises(ValueError):
        AgentDetector(min_events=1)


def flow(second: int, src_ip: str = "10.0.0.5"):
    start = datetime(2026, 10, 21, 12, 0, tzinfo=timezone.utc) + timedelta(seconds=second)

    return FlowRecord(
        start=start.isoformat(),
        end=(start + timedelta(seconds=1)).isoformat(),
        src_ip=src_ip,
        dst_ip="1.2.3.4",
        dst_port=443,
        protocol="tcp",
        hostname="chatgpt.com",
        provider="openai",
        usage_type="web",
        bytes_up=2000,
        bytes_down=8000,
        packets=20,
    )


def test_flow_timing_preferred_over_deduplicated_events():
    # Dedup turns rapid traffic into events exactly 5 s apart, which look
    # regular; the real connections underneath were irregular.
    events = [event(i * 5) for i in range(24)]
    flows = [flow(s) for s in (0, 1, 4, 6, 7, 11, 15, 16, 19, 24, 26, 30, 33, 34, 39, 45, 46, 52, 55, 58, 63, 69, 72, 75, 80, 88, 91, 96, 103, 110, 115)]

    result = AgentDetector().analyze(events, flows)[0]

    assert result.timing_source == "flows"
    assert "regular_timing" not in result.signals
    assert not result.agent_likely
    assert result.flow_count == len(flows)


def test_regular_connections_flagged_from_flows():
    flows = [flow(i * 3) for i in range(40)]

    result = AgentDetector().analyze([], flows)[0]

    assert result.timing_source == "flows"
    assert {"regular_timing", "high_frequency_burst"} <= set(result.signals)
    assert result.agent_likely


def test_events_used_when_no_flows():
    result = AgentDetector().analyze([event(i * 5) for i in range(10)])[0]

    assert result.timing_source == "events"
    assert "event" in result.evidence[0]


def test_sustained_irregular_activity_is_not_a_signal():
    # A person busy for 40 minutes, with a connection in every 5-minute window
    # but no regular rhythm.
    seconds = [0, 40, 250, 290, 610, 700, 905, 1130, 1210, 1500, 1580, 1830, 1990, 2100, 2390]

    result = AgentDetector().analyze([event(s) for s in seconds])[0]

    assert "regular_timing" not in result.signals
    assert "sustained_activity" not in result.signals
    assert result.score == 0


def test_unparseable_timestamps_skipped():
    bad = event(0)
    bad.timestamp = "not a time"

    result = AgentDetector().analyze([bad] + [event(i * 5) for i in range(1, 10)])[0]

    assert result.event_count == 10
    assert "regular_timing" in result.signals
