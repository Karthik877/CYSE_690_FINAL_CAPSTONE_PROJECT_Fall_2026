from datetime import datetime
from pathlib import Path

from sensor.capture import EventDeduplicator, events_from_pcap
from sensor.detector import ApiCallEvent

FIXTURES = Path(__file__).parent / "fixtures"
FIXTURE = FIXTURES / "sample_llm_traffic.pcap"


def make_event(timestamp, src_ip="10.0.0.5", provider="openai", method="dns_query"):
    return ApiCallEvent(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip="1.2.3.4",
        dst_port=443,
        hostname="chatgpt.com",
        provider=provider,
        usage_type="api",
        detection_method=method,
        packet_bytes=100,
    )


def test_events_from_pcap_detects_llm_calls_and_skips_others():
    # The fixture's DNS lookup has no answer and no connection after it, so it only
    # counts with confirmation off.
    events = list(events_from_pcap(str(FIXTURE), confirm_dns=False))

    providers = sorted(e.provider for e in events)
    assert providers == ["anthropic", "openai"]

    methods = {e.provider: e.detection_method for e in events}
    assert methods["openai"] == "tls_sni"
    assert methods["anthropic"] == "dns_query"


def test_unconfirmed_lookup_is_dropped_by_default():
    events = list(events_from_pcap(str(FIXTURE)))
    assert [(e.provider, e.detection_method) for e in events] == [("openai", "tls_sni")]


def test_real_captures_keep_every_event_with_confirmation():
    # On the team's captures every DNS-only detection was a real visit; confirmation must keep them,
    # including a lookup of only the HTTPS record while a cached address's connection stayed open.
    for name in ("consolidated.pcap", "grokandgpt.pcap"):
        plain = [(e.timestamp, e.hostname, e.detection_method)
                 for e in events_from_pcap(str(FIXTURES / name), confirm_dns=False)]
        confirmed = [(e.timestamp, e.hostname, e.detection_method) for e in events_from_pcap(str(FIXTURES / name))]
        # Lookups are held for the 10-second confirmation window, so they come out a little later.
        assert sorted(confirmed) == sorted(plain)


def test_dedup_collapses_burst_from_one_visit():
    events = [
        make_event("2026-09-18T21:15:16.100+00:00"),
        make_event("2026-09-18T21:15:16.120+00:00"),
        make_event("2026-09-18T21:15:16.300+00:00", method="tls_sni"),
    ]

    kept = list(EventDeduplicator(5).filter(events))

    assert len(kept) == 1
    assert kept[0].detection_method == "tls_sni"


def test_dedup_keeps_events_outside_window_and_other_keys():
    events = [
        make_event("2026-09-18T21:15:00+00:00"),
        make_event("2026-09-18T21:15:10+00:00"),
        make_event("2026-09-18T21:15:10+00:00", provider="groq"),
        make_event("2026-09-18T21:15:10+00:00", src_ip="10.0.0.6"),
    ]

    assert len(list(EventDeduplicator(5).filter(events))) == 4


def test_dedup_window_zero_disables_deduplication():
    events = [make_event("2026-09-18T21:15:16+00:00")] * 3

    assert len(list(EventDeduplicator(0).filter(events))) == 3


def test_real_capture_attributes_usage_to_client_only():
    events = list(events_from_pcap(str(FIXTURES / "grokandgpt.pcap")))

    assert {e.src_ip for e in events} == {"10.0.2.15"}
    assert [e.provider for e in events].count("openai") == 1


def test_real_capture_detects_claude_over_http3():
    events = list(events_from_pcap(str(FIXTURES / "consolidated.pcap"), dedup_window=0))

    assert "quic_sni" in {e.detection_method for e in events if e.provider == "anthropic"}
    assert {e.src_ip for e in events} == {"10.0.2.15"}


def test_dedup_reports_handshake_with_server_ip_instead_of_dns():
    dns = make_event("2026-09-18T21:15:16.100+00:00")
    dns.dst_ip = "68.105.28.11"
    quic = make_event("2026-09-18T21:15:16.118+00:00", method="quic_sni")
    quic.dst_ip = "160.79.104.10"

    kept = list(EventDeduplicator(5).filter([dns, quic]))

    assert len(kept) == 1
    assert kept[0].detection_method == "quic_sni"
    assert kept[0].dst_ip == "160.79.104.10"


def test_dedup_reports_dns_without_handshake_after_window_or_flush():
    dedup = EventDeduplicator(5)
    dns = make_event("2026-09-18T21:15:16+00:00")

    assert dedup.push(dns) == []
    assert dedup.release(datetime.fromisoformat("2026-09-18T21:15:20+00:00").timestamp()) == []
    assert dedup.release(datetime.fromisoformat("2026-09-18T21:15:21+00:00").timestamp()) == [dns]

    dedup.push(make_event("2026-09-18T21:16:00+00:00", provider="groq"))
    assert [e.provider for e in dedup.flush()] == ["groq"]


def test_real_capture_reports_handshakes_after_dedup():
    events = list(events_from_pcap(str(FIXTURES / "consolidated.pcap")))
    methods = {e.detection_method for e in events}

    assert len(events) == 25
    assert {"tls_sni", "quic_sni"} <= methods
