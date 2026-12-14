"""Tests for the script-fingerprint signals in agent detection, judged against each source's baseline."""

from datetime import datetime, timedelta, timezone

import pytest

from sensor.agent_detector import AgentDetector
from sensor.baseline import UserBaseline, build_baselines
from sensor.cli import main
from sensor.detector import ApiCallEvent
from sensor.records import write_records

SRC = "10.0.0.5"
DAY = datetime(2026, 10, 21, 14, 0, tzinfo=timezone.utc)  # 10:00 in New York


def call(when: datetime, client_type: str = "script", method: str = "tls_sni", src: str = SRC) -> ApiCallEvent:
    return ApiCallEvent(
        timestamp=when.isoformat(),
        src_ip=src,
        dst_ip="1.2.3.4",
        dst_port=443,
        hostname="api.openai.com",
        provider="openai",
        usage_type="api" if client_type == "script" else "web",
        detection_method=method,
        packet_bytes=500,
        client_fingerprint="t13d1516h2_8daaf6152771_02713d6af862" if client_type else "",
        client_type=client_type if method != "dns_query" else "",
    )


def history(days: int, scripts_per_day: int, browsers_per_day: int = 3) -> list[ApiCallEvent]:
    """Calls spread over past days at irregular times, so no timing signal fires."""
    calls = []
    for d in range(1, days + 1):
        start = DAY - timedelta(days=d)
        for i in range(scripts_per_day):
            calls.append(call(start + timedelta(minutes=7 * i + i * i)))
        for i in range(browsers_per_day):
            calls.append(call(start + timedelta(minutes=11 * i + 2), client_type="browser"))
    return calls


def today(scripts: int, client_type: str = "script") -> list[ApiCallEvent]:
    """Irregularly spaced connections today, minutes apart, so only the script signal can fire."""
    return [call(DAY + timedelta(minutes=3 * i + (i * i) % 7), client_type) for i in range(scripts)]


def detector(events: list[ApiCallEvent]) -> AgentDetector:
    return AgentDetector(baselines=build_baselines(events), timezone="America/New_York")


def test_baseline_records_fingerprinted_days_and_script_use():
    baseline = build_baselines(history(6, scripts_per_day=4))[SRC]

    assert baseline.fingerprint_days == 6
    assert baseline.script_days == 6
    assert baseline.metrics["script_connections"].median == 4


def test_baseline_without_handshakes_has_no_script_history():
    dns_only = [call(DAY - timedelta(days=d), method="dns_query") for d in range(1, 7)]
    baseline = build_baselines(dns_only)[SRC]

    assert baseline.fingerprint_days == 0
    assert "script_connections" not in baseline.metrics


def test_baseline_saved_before_fingerprinting_still_loads():
    data = build_baselines(history(6, scripts_per_day=0))[SRC].to_dict()
    del data["fingerprint_days"], data["script_days"]

    loaded = UserBaseline.from_dict(data)

    assert loaded.fingerprint_days == 0 and loaded.script_days == 0


def test_scripts_new_to_a_browser_only_user_are_agent_likely():
    result = detector(history(6, scripts_per_day=0)).analyze(today(8))[0]

    assert result.signals == ["new_script_client"]
    assert result.agent_likely
    assert "none in this source's 6 fingerprinted baseline days" in result.evidence[0]


def test_a_few_scripts_are_below_the_minimum():
    result = detector(history(6, scripts_per_day=0)).analyze(today(4))[0]

    assert result.signals == []


def test_browser_connections_never_count_as_scripts():
    result = detector(history(6, scripts_per_day=0)).analyze(today(20, client_type="browser"))[0]

    assert result.signals == []


def test_a_developer_at_their_usual_level_is_not_flagged():
    result = detector(history(6, scripts_per_day=10)).analyze(today(12))[0]

    assert result.signals == []
    assert not result.agent_likely


def test_far_more_scripts_than_usual_is_agent_likely():
    result = detector(history(6, scripts_per_day=5)).analyze(today(40))[0]

    assert result.signals == ["script_increase"]
    assert result.agent_likely
    assert "40 vs. typical 5" in result.evidence[0]


def test_no_baseline_gives_a_weaker_signal_that_needs_timing_too():
    result = AgentDetector().analyze(today(8))[0]

    assert result.signals == ["script_client"]
    assert result.score == 30
    assert not result.agent_likely


def test_script_signal_adds_to_timing_signals():
    regular = [call(DAY + timedelta(seconds=30 * i)) for i in range(8)]

    result = AgentDetector().analyze(regular)[0]

    assert "regular_timing" in result.signals and "script_client" in result.signals
    assert result.score == 70
    assert result.agent_likely


def test_too_few_fingerprinted_days_counts_as_no_history():
    result = detector(history(3, scripts_per_day=0)).analyze(today(8))[0]

    assert result.signals == ["script_client"]


def test_script_counts_are_per_local_day():
    # 4 scripts late on one local day and 4 early the next: neither day reaches 5.
    late = [call(datetime(2026, 10, 22, 3, 50, tzinfo=timezone.utc) + timedelta(minutes=2 * i)) for i in range(4)]
    early = [call(datetime(2026, 10, 22, 4, 10, tzinfo=timezone.utc) + timedelta(minutes=3 * i)) for i in range(4)]

    result = detector(history(6, scripts_per_day=0)).analyze(late + early)[0]

    assert not {"new_script_client", "script_client"} & set(result.signals)


def test_invalid_script_thresholds_are_rejected():
    with pytest.raises(ValueError):
        AgentDetector(min_script_connections=0)


def test_cli_judges_scripts_against_the_baseline_file(tmp_path, capsys):
    history_file, today_file = tmp_path / "history.jsonl", tmp_path / "today.jsonl"
    write_records(history(6, scripts_per_day=0), history_file)
    write_records(today(8), today_file)
    baseline_file = tmp_path / "baselines.json"

    assert main(["--records", str(history_file), "--build-baseline", str(baseline_file)]) == 0
    assert main(["--records", str(today_file), "--baseline", str(baseline_file), "--agent-detection"]) == 0

    printed = capsys.readouterr().out
    assert "Signals: new_script_client" in printed
    assert "Automation-like pattern detected: True" in printed
