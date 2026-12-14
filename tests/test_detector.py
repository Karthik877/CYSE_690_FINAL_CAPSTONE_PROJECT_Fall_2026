import struct

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from sensor.detector import extract_sni, process_packet


def build_client_hello(sni: bytes) -> bytes:
    server_name_entry = b"\x00" + struct.pack(">H", len(sni)) + sni
    server_name_list = struct.pack(">H", len(server_name_entry)) + server_name_entry
    server_name_ext = struct.pack(">HH", 0x0000, len(server_name_list)) + server_name_list

    extensions = server_name_ext
    body = (
        b"\x03\x03"           # client version (TLS 1.2)
        + b"\x00" * 32          # random
        + b"\x00"               # session id length
        + b"\x00\x02\x13\x01"   # cipher suites length + one suite
        + b"\x01\x00"           # compression methods length + null method
        + struct.pack(">H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + struct.pack(">I", len(body))[1:] + body
    record = b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake
    return record


def test_extract_sni_finds_hostname():
    payload = build_client_hello(b"api.openai.com")
    assert extract_sni(payload) == "api.openai.com"


def test_extract_sni_returns_none_for_non_tls():
    assert extract_sni(b"GET / HTTP/1.1\r\n") is None


def test_process_packet_detects_tls_sni_llm_call():
    payload = build_client_hello(b"api.openai.com")
    pkt = Ether() / IP(src="10.0.0.5", dst="1.2.3.4") / TCP(dport=443) / Raw(load=payload)

    events = process_packet(pkt)

    assert len(events) == 1
    event = events[0]
    assert event.provider == "openai"
    assert event.hostname == "api.openai.com"
    assert event.detection_method == "tls_sni"
    assert event.src_ip == "10.0.0.5"
    assert event.dst_port == 443


def test_process_packet_ignores_unrelated_tls_traffic():
    payload = build_client_hello(b"example.com")
    pkt = Ether() / IP(src="10.0.0.5", dst="1.2.3.4") / TCP(dport=443) / Raw(load=payload)

    assert process_packet(pkt) == []


def test_process_packet_detects_dns_query_for_llm_provider():
    pkt = (
        Ether()
        / IP(src="10.0.0.5", dst="8.8.8.8")
        / UDP(dport=53)
        / DNS(rd=1, qd=DNSQR(qname="api.anthropic.com"))
    )

    events = process_packet(pkt)

    assert len(events) == 1
    event = events[0]
    assert event.provider == "anthropic"
    assert event.hostname == "api.anthropic.com"
    assert event.detection_method == "dns_query"


def test_process_packet_ignores_dns_responses():
    pkt = (
        Ether()
        / IP(src="8.8.8.8", dst="10.0.0.5")
        / UDP(sport=53, dport=33000)
        / DNS(qr=1, qd=DNSQR(qname="api.anthropic.com"))
    )

    assert process_packet(pkt) == []


def test_process_packet_detects_quic_initial_sni():
    from tests.test_quic import build_initial, client_hello_message

    datagram = build_initial([(0, client_hello_message(b"claude.ai"))])
    pkt = Ether() / IP(src="10.0.0.5", dst="1.2.3.4") / UDP(sport=50000, dport=443) / Raw(load=datagram)

    events = process_packet(pkt)

    assert len(events) == 1
    event = events[0]
    assert event.provider == "anthropic"
    assert event.usage_type == "web"
    assert event.detection_method == "quic_sni"


def test_process_packet_detects_tls_sni_over_ipv6():
    from scapy.layers.inet6 import IPv6

    payload = build_client_hello(b"api.openai.com")
    pkt = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IPv6(src="2001:db8::5", dst="2001:db8::1")
        / TCP(dport=443)
        / Raw(load=payload)
    )

    events = process_packet(pkt)

    assert len(events) == 1
    assert events[0].provider == "openai"
    assert events[0].src_ip == "2001:db8::5"
