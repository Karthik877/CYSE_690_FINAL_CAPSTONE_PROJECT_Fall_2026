import json
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from sensor.capture import events_from_pcap
from sensor.detector import ApiCallEvent, extract_hostnames, process_packet
from sensor.packet_sim import quic_initial, with_sni
from sensor.quic import QuicSniTracker
from sensor.records import read_records, write_records
from tests.test_detector import build_client_hello

FIXTURES = Path(__file__).parent / "fixtures" / "client_hellos"
_ENTRIES = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
MANIFEST = {c["client"]: c for c in _ENTRIES["clients"] + _ENTRIES["quic_clients"]}
MACS = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}


def real(name):
    return (FIXTURES / f"{name}.bin").read_bytes()


def tls_packet(payload, src="10.0.0.5", sport=50000, ts=1_800_000_000.0):
    pkt = Ether(**MACS) / IP(src=src, dst="203.0.113.20") / TCP(sport=sport, dport=443, flags="PA", seq=1) / Raw(payload)
    pkt.time = ts
    return pkt


def quic_packets(message, src="10.0.0.5", sport=50001, dcid=bytes(range(8))):
    half = len(message) // 2
    datagrams = [
        quic_initial([(half, message[half:])], dcid, packet_number=1),
        quic_initial([(0, message[:half])], dcid, packet_number=0),
    ]
    return [Ether(**MACS) / IP(src=src, dst="203.0.113.21") / UDP(sport=sport, dport=443) / Raw(d) for d in datagrams]


def test_tls_event_from_a_browser_carries_its_ja4_and_browser_type():
    [event] = process_packet(tls_packet(real("chrome")))

    assert event.detection_method == "tls_sni"
    assert event.client_fingerprint == MANIFEST["chrome"]["ja4_wireshark"]
    assert event.client_type == "browser"


def test_tls_event_from_an_sdk_is_a_script():
    [event] = process_packet(tls_packet(real("openai-sdk")))

    assert event.provider == "openai"
    assert event.usage_type == "api"
    assert event.client_fingerprint == MANIFEST["openai-sdk"]["ja4_wireshark"]
    assert event.client_type == "script"


def test_quic_event_from_a_real_quic_hello_carries_its_fingerprint_and_browser_type():
    message = with_sni(real("firefox-quic-16"), "claude.ai")[5:]
    tracker = QuicSniTracker()

    events = [e for pkt in quic_packets(message) for e in process_packet(pkt, tracker)]

    assert len(events) == 1
    event = events[0]
    assert event.detection_method == "quic_sni"
    assert event.provider == "anthropic"
    assert event.client_fingerprint == MANIFEST["firefox-quic-16"]["ja4_wireshark"]
    assert event.client_type == "browser"


def test_a_tcp_hello_carried_over_quic_is_not_called_a_browser():
    tracker = QuicSniTracker()

    [event] = [e for pkt in quic_packets(real("firefox")[5:]) for e in process_packet(pkt, tracker)]

    assert event.client_fingerprint == "q" + MANIFEST["firefox"]["ja4_wireshark"][1:]
    assert event.client_type == "unknown"


def test_quic_tracker_feed_still_returns_the_hostname():
    tracker = QuicSniTracker()
    packets = quic_packets(real("chrome")[5:])

    results = [tracker.feed(("10.0.0.5", 50001, "203.0.113.21", 443), bytes(p[Raw].load)) for p in packets]

    assert results == [None, "chatgpt.com"]


def test_dns_event_has_no_fingerprint():
    pkt = Ether(**MACS) / IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=53000, dport=53) / DNS(rd=1, qd=DNSQR(qname="claude.ai"))

    [event] = process_packet(pkt)

    assert event.detection_method == "dns_query"
    assert event.client_fingerprint == ""
    assert event.client_type == ""


def test_extract_hostnames_fingerprints_non_llm_hosts_too():
    [(method, hostname, port, client)] = extract_hostnames(tls_packet(build_client_hello(b"example.com")))

    assert (method, hostname, port) == ("tls_sni", "example.com", 443)
    assert client is not None
    assert client.ja4.startswith("t12d")


def test_dedup_keeps_the_handshake_so_the_fingerprint_survives(tmp_path):
    dns = Ether(**MACS) / IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=53000, dport=53) / DNS(rd=1, qd=DNSQR(qname="chatgpt.com"))
    dns.time = 1_800_000_000.0
    pcap = tmp_path / "visit.pcap"
    wrpcap(str(pcap), [dns, tls_packet(real("edge"), ts=1_800_000_000.03)])

    events = list(events_from_pcap(str(pcap)))

    assert len(events) == 1
    assert events[0].detection_method == "tls_sni"
    assert events[0].client_type == "browser"


def test_new_fields_are_saved_and_loaded_from_jsonl(tmp_path):
    [event] = process_packet(tls_packet(real("curl")))
    path = tmp_path / "events.jsonl"

    write_records([event], path)
    [loaded], _ = read_records(path)

    assert json.loads(path.read_text(encoding="utf-8").splitlines()[0])["client_type"] == "script"
    assert loaded == event


def test_jsonl_written_before_fingerprints_existed_still_loads(tmp_path):
    old = {
        "timestamp": "2026-10-01T12:00:00+00:00", "src_ip": "10.0.0.5", "dst_ip": "203.0.113.20",
        "dst_port": 443, "hostname": "claude.ai", "provider": "anthropic", "usage_type": "web",
        "detection_method": "tls_sni", "packet_bytes": 600,
    }
    path = tmp_path / "old.jsonl"
    path.write_text(json.dumps(old) + "\n", encoding="utf-8")

    [loaded], _ = read_records(path)

    assert loaded.client_fingerprint == ""
    assert loaded.client_type == ""


def test_events_can_still_be_built_without_the_new_fields():
    event = ApiCallEvent(
        timestamp="2026-10-01T12:00:00+00:00", src_ip="10.0.0.5", dst_ip="203.0.113.20", dst_port=443,
        hostname="claude.ai", provider="anthropic", usage_type="web", detection_method="tls_sni", packet_bytes=600,
    )

    assert event.to_dict()["client_fingerprint"] == ""
    assert event.to_dict()["client_type"] == ""
