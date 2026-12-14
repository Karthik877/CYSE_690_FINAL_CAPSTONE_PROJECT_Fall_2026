from collections import Counter

import pytest

from sensor.packet_sim import render, write_pcap
from sensor.tshark_check import TsharkNotFound, compare, cross_check, find_tshark, parse_tshark_output
from tests.test_packet_sim import make_call

try:
    TSHARK = find_tshark()
except TsharkNotFound:
    TSHARK = None

needs_tshark = pytest.mark.skipif(TSHARK is None, reason="tshark is not installed")


def test_parse_tshark_output_classifies_dns_tls_and_quic():
    text = "\n".join([
        "10.0.0.5\t\teth:ethertype:ip:udp:dns\t\tclaude.ai\t0",
        "10.0.0.5\t\teth:ethertype:ip:udp:dns\t\tclaude.ai\t1",
        "10.0.0.5\t\teth:ethertype:ip:tcp:tls\tclaude.ai\t\t",
        "\t2001:db8::5\teth:ethertype:ipv6:udp:quic:tls\tgrok.com\t\t",
    ])

    assert parse_tshark_output(text) == Counter({
        ("10.0.0.5", "dns_query", "claude.ai"): 1,
        ("10.0.0.5", "tls_sni", "claude.ai"): 1,
        ("2001:db8::5", "quic_sni", "grok.com"): 1,
    })


def test_compare_reports_disagreements_on_both_sides():
    sensor = Counter({("10.0.0.5", "tls_sni", "claude.ai"): 2, ("10.0.0.5", "dns_query", "grok.com"): 1})
    tshark = Counter({("10.0.0.5", "tls_sni", "claude.ai"): 1, ("10.0.0.5", "quic_sni", "grok.com"): 1})

    check = compare("x.pcap", sensor, tshark)

    assert check.agreed == 1
    assert check.sensor_only == Counter({("10.0.0.5", "tls_sni", "claude.ai"): 1, ("10.0.0.5", "dns_query", "grok.com"): 1})
    assert check.tshark_only == Counter({("10.0.0.5", "quic_sni", "grok.com"): 1})
    assert not check.matches
    assert check.agreement == 0.25


@needs_tshark
@pytest.mark.parametrize("condition", ["plain", "doh_ech"])
def test_sensor_and_tshark_agree_on_rendered_traffic(tmp_path, condition):
    calls = [
        make_call("claude.ai", "anthropic", timestamp="2026-08-31T15:00:00+00:00"),
        make_call("chatgpt.com", "openai", timestamp="2026-08-31T15:05:00+00:00"),
        make_call("api.openai.com", "openai", "api", timestamp="2026-08-31T15:10:00+00:00"),
        make_call("grok.com", "x_ai", timestamp="2026-08-31T15:15:00+00:00"),
    ]
    pcap = tmp_path / f"{condition}.pcap"
    write_pcap(render(calls, condition, trap_rate=1.0), str(pcap))

    check = cross_check(pcap, TSHARK)

    assert check.agreed > 0
    assert check.matches, check
