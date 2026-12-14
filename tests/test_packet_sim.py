import pytest
from scapy.layers.dns import DNS
from scapy.layers.inet import TCP, UDP

from sensor.detector import ApiCallEvent, process_packet
from sensor.packet_sim import (
    CONDITIONS,
    ECH_OUTER_SNI,
    VPN_IP,
    client_hello_message,
    client_hello_record,
    quic_initial,
    render,
)
from sensor.quic import QuicSniTracker
from sensor.tcp_stream import TcpHelloTracker
from sensor.tls import extract_sni

CONN = ("10.0.0.5", 50000, "203.0.113.20", 443)


def make_call(hostname, provider, usage_type="web", timestamp="2026-08-31T15:00:00+00:00", src_ip="10.20.0.10"):
    return ApiCallEvent(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip="203.0.113.10",
        dst_port=443,
        hostname=hostname,
        provider=provider,
        usage_type=usage_type,
        detection_method="tls_sni",
        packet_bytes=571,
    )


def tcp_payloads_by_connection(packets):
    joined = {}
    for p in packets:
        if p.haslayer(TCP) and bytes(p[TCP].payload):
            key = (p["IP"].src, p[TCP].sport, p["IP"].dst, p[TCP].dport)
            joined[key] = joined.get(key, b"") + bytes(p[TCP].payload)
    return joined


def detect(packets):
    quic, tcp = QuicSniTracker(), TcpHelloTracker()
    return [event for pkt in packets for event in process_packet(pkt, quic, tcp)]


def test_client_hello_record_carries_sni_with_padding():
    assert extract_sni(client_hello_record("claude.ai", padding=1600)) == "claude.ai"


def test_split_and_reordered_quic_initials_reassemble():
    message = client_hello_message("grok.com", padding=1600)
    half = len(message) // 2
    dcid = bytes(range(8))
    tracker = QuicSniTracker()

    assert tracker.feed(CONN, quic_initial([(half, message[half:])], dcid, packet_number=1)) is None
    assert tracker.feed(CONN, quic_initial([(0, message[:half])], dcid, packet_number=0)) == "grok.com"


def test_plain_render_is_time_ordered_and_detected():
    calls = [
        make_call("claude.ai", "anthropic", timestamp="2026-08-31T15:00:00+00:00"),
        make_call("api.openai.com", "openai", "api", timestamp="2026-08-31T15:10:00+00:00"),
    ]

    traffic = render(calls, "plain", trap_rate=0)
    times = [float(p.time) for p in traffic.packets]

    assert times == sorted(times)
    # Three queries per visit (A, AAAA, HTTPS) and the resolver's answer to each.
    assert sum(p.haslayer(DNS) and p[DNS].qr == 0 for p in traffic.packets) == 6
    assert sum(p.haslayer(DNS) and p[DNS].qr == 1 for p in traffic.packets) == 6
    assert {(e.provider, e.detection_method) for e in detect(traffic.packets) if e.detection_method != "dns_query"} <= {
        ("anthropic", "tls_sni"), ("anthropic", "quic_sni"), ("openai", "tls_sni"), ("openai", "quic_sni"),
    }
    assert {e.provider for e in detect(traffic.packets)} == {"anthropic", "openai"}


def test_http3_off_sends_only_tcp_handshakes():
    traffic = render([make_call("claude.ai", "anthropic")], "http3_off", trap_rate=0)

    assert any(p.haslayer(TCP) for p in traffic.packets)
    assert not any(p.haslayer(UDP) and p[UDP].dport == 443 for p in traffic.packets)


def test_doh_removes_plaintext_dns():
    traffic = render([make_call("claude.ai", "anthropic")], "doh", trap_rate=0)

    assert not any(p.haslayer(DNS) for p in traffic.packets)
    assert {e.provider for e in detect(traffic.packets)} == {"anthropic"}


def test_ech_hides_sni_for_ech_hosts_only():
    calls = [
        make_call("chatgpt.com", "openai", timestamp="2026-08-31T15:00:00+00:00"),
        make_call("claude.ai", "anthropic", timestamp="2026-08-31T15:10:00+00:00"),
    ]

    traffic = render(calls, "doh_ech", trap_rate=0, http3_share=0)
    snis = {extract_sni(hello) for hello in tcp_payloads_by_connection(traffic.packets).values()}

    assert ECH_OUTER_SNI in snis
    assert "claude.ai" in snis
    assert "chatgpt.com" not in snis
    assert {e.provider for e in detect(traffic.packets)} == {"anthropic"}


def test_vpn_hides_everything():
    traffic = render([make_call("claude.ai", "anthropic")], "vpn", trap_rate=0)

    assert traffic.packets
    assert all(p.haslayer(UDP) and p["IP"].dst == VPN_IP for p in traffic.packets)
    assert detect(traffic.packets) == []


def test_traps_are_the_same_in_every_condition():
    calls = [make_call("claude.ai", "anthropic", timestamp=f"2026-08-31T15:{m:02d}:00+00:00") for m in range(40)]

    traps = {c: [(t.kind, t.hostname) for t in render(calls, c, trap_rate=0.5).traps] for c in CONDITIONS}

    assert traps["plain"]
    assert all(t == traps["plain"] for t in traps.values())


def test_render_is_deterministic_for_a_seed():
    calls = [make_call("claude.ai", "anthropic")]

    first = [bytes(p) for p in render(calls, "plain", seed=690).packets]
    second = [bytes(p) for p in render(calls, "plain", seed=690).packets]

    assert first == second


def test_unknown_condition_is_rejected():
    with pytest.raises(ValueError):
        render([make_call("claude.ai", "anthropic")], "tor")


def test_connections_never_reuse_a_source_port_to_the_same_server():
    calls = [
        make_call("api.openai.com", "openai", "api", timestamp=f"2026-08-31T{9 + m // 60:02d}:{m % 60:02d}:00+00:00")
        for m in range(500)
    ]

    traffic = render(calls, "plain", trap_rate=0)
    syns = [
        (p["IP"].src, p.sport, p["IP"].dst, p.dport)
        for p in traffic.packets
        if p.haslayer(TCP) and p[TCP].flags == "S"
    ]

    assert len(syns) == 500
    assert len(set(syns)) == 500
    assert not any(p.haslayer(UDP) and p.dport == 443 for p in traffic.packets)


def test_with_sni_keeps_every_real_template_fingerprint():
    from sensor.fingerprint import fingerprint, parse_client_hello
    from sensor.packet_sim import load_templates, with_sni

    templates = load_templates()
    for kind, transport in (("browser", "t"), ("script", "t")):
        for record in templates[kind].values():
            rewritten = with_sni(record, "gemini.google.com")
            assert parse_client_hello(rewritten).sni == "gemini.google.com"
            assert fingerprint(rewritten, transport) == fingerprint(record, transport)
    for records in templates["quic"].values():
        for record in records:
            rewritten = with_sni(record, "gemini.google.com")
            assert parse_client_hello(rewritten).sni == "gemini.google.com"
            assert fingerprint(rewritten, "q") == fingerprint(record, "q")


def _users_of(browser, count=200):
    import random

    from sensor.packet_sim import _Renderer, load_templates

    renderer = _Renderer("plain", random.Random(1), 0.5, (), load_templates())
    return [ip for ip in (f"10.20.{i // 250}.{i % 250 + 1}" for i in range(count)) if renderer.client_for(ip, "web") == browser]


def _quic_events(src, http3_share=1.0, minutes=30):
    calls = [make_call("claude.ai", "anthropic", timestamp=f"2026-08-31T15:{m:02d}:00+00:00", src_ip=src) for m in range(minutes)]
    return [e for e in detect(render(calls, "doh", trap_rate=0, http3_share=http3_share).packets) if e.detection_method == "quic_sni"]


def test_firefox_users_send_real_quic_hellos_classified_as_browsers():
    import json
    from pathlib import Path

    manifest = json.loads((Path(__file__).parent / "fixtures" / "client_hellos" / "manifest.json").read_text(encoding="utf-8"))
    real_quic_ja4s = {c["ja4_wireshark"] for c in manifest["quic_clients"]}

    events = _quic_events(_users_of("firefox")[0])

    assert len(events) == 30
    assert {e.client_type for e in events} == {"browser"}
    assert {e.client_fingerprint for e in events} <= real_quic_ja4s
    assert all(e.hostname == "claude.ai" for e in events)


def test_chrome_and_edge_users_stay_on_tcp_without_a_real_quic_hello():
    for browser in ("chrome", "edge"):
        src = _users_of(browser)[0]

        assert _quic_events(src) == []


def test_quic_hello_choice_is_stable_for_a_user_and_site():
    src = _users_of("firefox")[0]

    first = [e.client_fingerprint for e in _quic_events(src)]
    second = [e.client_fingerprint for e in _quic_events(src)]

    assert first == second
    assert len(set(first)) == 1


def test_real_templates_give_browsers_for_web_use_and_scripts_for_api_use():
    calls = [
        make_call("claude.ai", "anthropic", timestamp="2026-08-31T15:00:00+00:00"),
        make_call("api.openai.com", "openai", "api", timestamp="2026-08-31T15:10:00+00:00"),
    ]

    events = detect(render(calls, "doh", trap_rate=0).packets)

    assert {(e.provider, e.client_type) for e in events} == {("anthropic", "browser"), ("openai", "script")}


def test_scripts_never_use_http3():
    calls = [make_call("api.anthropic.com", "anthropic", "api", timestamp=f"2026-08-31T15:{m:02d}:00+00:00") for m in range(30)]

    traffic = render(calls, "plain", trap_rate=0, http3_share=1.0)

    assert not any(p.haslayer(UDP) and p.dport == 443 for p in traffic.packets)


def test_tcp_handshakes_start_with_a_syn_and_are_segmented_like_real_tcp():
    from sensor.packet_sim import TCP_MSS

    traffic = render([make_call("chatgpt.com", "openai")], "http3_off", trap_rate=0)
    tcp = [p for p in traffic.packets if p.haslayer(TCP)]

    assert tcp[0][TCP].flags == "S"
    data = tcp[1:]
    assert len(data) >= 2
    assert all(len(bytes(p[TCP].payload)) <= TCP_MSS for p in data)
    assert data[0][TCP].seq == (tcp[0][TCP].seq + 1) % 2**32
    for prev, nxt in zip(data, data[1:]):
        assert nxt[TCP].seq == (prev[TCP].seq + len(bytes(prev[TCP].payload))) % 2**32


def test_each_user_keeps_one_browser_and_users_vary():
    from sensor.packet_sim import _Renderer, load_templates
    import random

    renderer = _Renderer("plain", random.Random(1), 0.5, (), load_templates())
    picks = {f"10.20.{i}.10": renderer.client_for(f"10.20.{i}.10", "web") for i in range(60)}

    assert all(renderer.client_for(ip, "web") == name for ip, name in picks.items())
    assert {"chrome", "edge", "firefox"} <= set(picks.values())
    assert set(renderer.client_for(ip, "api") for ip in picks) <= {
        "openai-sdk", "anthropic-sdk", "python-httpx", "python-requests", "curl",
    }


def test_synthetic_templates_keep_one_packet_per_handshake():
    traffic = render([make_call("claude.ai", "anthropic")], "http3_off", trap_rate=0, templates="synthetic")
    tcp = [p for p in traffic.packets if p.haslayer(TCP)]

    assert len(tcp) == 1
    assert extract_sni(bytes(tcp[0][TCP].payload)) == "claude.ai"


def test_unknown_template_mode_and_missing_templates_are_rejected(tmp_path):
    from sensor.packet_sim import load_templates

    with pytest.raises(ValueError):
        render([make_call("claude.ai", "anthropic")], "plain", templates="fake")
    with pytest.raises(FileNotFoundError):
        load_templates(str(tmp_path))
