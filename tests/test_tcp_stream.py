import struct
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from sensor.detector import process_packet
from sensor.packet_sim import TCP_MSS, with_sni
from sensor.tcp_stream import MAX_CLIENT_HELLO_BYTES, TcpHelloTracker, complete_client_hello
from sensor.tls import extract_sni

FIXTURES = Path(__file__).parent / "fixtures" / "client_hellos"
CONN = ("10.0.0.5", 50000, "203.0.113.20", 443)


def real(name):
    return (FIXTURES / f"{name}.bin").read_bytes()


def segments(record, mss=TCP_MSS):
    return [record[i:i + mss] for i in range(0, len(record), mss)]


def test_chrome_fixture_puts_the_sni_past_the_first_segment():
    record = real("chrome")
    assert extract_sni(record) == "chatgpt.com"
    assert extract_sni(segments(record)[0]) is None


def test_single_segment_hello_is_returned_immediately():
    tracker = TcpHelloTracker()
    record = real("curl")

    assert tracker.feed(CONN, 1000, record) == record


def test_two_segments_in_order_after_syn():
    tracker = TcpHelloTracker()
    first, second = segments(real("chrome"))

    assert tracker.feed(CONN, 999, b"", syn=True) is None
    assert tracker.feed(CONN, 1000, first) is None
    assert tracker.feed(CONN, 1000 + len(first), second) == real("chrome")


def test_two_segments_in_order_without_a_captured_syn():
    tracker = TcpHelloTracker()
    record = with_sni(real("chrome"), "claude.ai")
    first, second = segments(record)

    assert tracker.feed(CONN, 5000, first) is None
    assert extract_sni(tracker.feed(CONN, 5000 + len(first), second)) == "claude.ai"


def test_segments_out_of_order_after_syn():
    tracker = TcpHelloTracker()
    first, second = segments(real("chrome"))

    tracker.feed(CONN, 999, b"", syn=True)
    assert tracker.feed(CONN, 1000 + len(first), second) is None
    assert tracker.feed(CONN, 1000, first) == real("chrome")


def test_second_segment_first_without_syn_is_not_recoverable():
    tracker = TcpHelloTracker()
    first, second = segments(real("chrome"))

    assert tracker.feed(CONN, 1000 + len(first), second) is None
    assert tracker.feed(CONN, 1000, first) is None


def test_data_in_the_syn_starts_one_past_its_sequence_number():
    tracker = TcpHelloTracker()
    record = real("python-requests")

    assert tracker.feed(CONN, 41, record, syn=True) == record


def test_retransmission_after_completion_is_not_reported_again():
    tracker = TcpHelloTracker()
    first, second = segments(real("chrome"))
    tracker.feed(CONN, 999, b"", syn=True)
    tracker.feed(CONN, 1000, first)
    assert tracker.feed(CONN, 1000 + len(first), second) is not None

    assert tracker.feed(CONN, 1000, first) is None
    assert tracker.feed(CONN, 1000 + len(first), second) is None


def test_new_syn_on_a_reused_port_starts_a_new_connection():
    tracker = TcpHelloTracker()
    record = real("curl")
    assert tracker.feed(CONN, 1000, record) is not None

    tracker.feed(CONN, 7000, b"", syn=True)

    assert tracker.feed(CONN, 7001, record) == record


def test_overlapping_retransmitted_segments_still_reassemble():
    tracker = TcpHelloTracker()
    record = real("firefox")
    tracker.feed(CONN, 99, b"", syn=True)

    assert tracker.feed(CONN, 100, record[:1000]) is None
    assert tracker.feed(CONN, 100 + 800, record[800:1200]) is None
    assert tracker.feed(CONN, 100 + 1100, record[1100:]) == record


def test_sequence_numbers_wrapping_past_2_32():
    tracker = TcpHelloTracker()
    first, second = segments(real("chrome"))
    start = 2**32 - 100

    tracker.feed(CONN, start - 1, b"", syn=True)
    assert tracker.feed(CONN, start, first) is None
    assert tracker.feed(CONN, (start + len(first)) % 2**32, second) == real("chrome")


def test_non_tls_streams_are_ignored():
    tracker = TcpHelloTracker()
    tracker.feed(CONN, 99, b"", syn=True)

    assert tracker.feed(CONN, 100, b"GET / HTTP/1.1\r\nHost: claude.ai\r\n\r\n") is None
    assert tracker.feed(CONN, 140, real("curl")) is None


def test_a_hello_larger_than_the_limit_never_completes():
    tracker = TcpHelloTracker()
    oversized = b"\x16\x03\x01\xff\xff\x01" + (MAX_CLIENT_HELLO_BYTES * 2).to_bytes(3, "big") + b"\x00" * 1400
    tracker.feed(CONN, 99, b"", syn=True)

    for i in range(20):
        assert tracker.feed(CONN, 100 + i * 1400, oversized if i == 0 else b"\x00" * 1400) is None


def test_pending_connections_are_bounded():
    tracker = TcpHelloTracker(max_pending=5)
    first, _ = segments(real("chrome"))

    for port in range(100):
        tracker.feed(("10.0.0.5", 40000 + port, "203.0.113.20", 443), 1000, first)

    assert len(tracker._pending) == 5


def test_complete_client_hello_handles_a_hello_split_across_tls_records():
    message = real("chrome")[5:]
    half = len(message) // 2
    two_records = (
        b"\x16\x03\x01" + struct.pack(">H", half) + message[:half]
        + b"\x16\x03\x01" + struct.pack(">H", len(message) - half) + message[half:]
    )

    assert complete_client_hello(two_records[:-1]) is None
    assert complete_client_hello(two_records + b"extra") == two_records


def test_sensor_reports_a_segmented_browser_hello_with_its_fingerprint():
    tracker = TcpHelloTracker()
    first, second = segments(real("chrome"))
    base = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.5", dst="203.0.113.20")
    packets = [
        base / TCP(sport=50000, dport=443, flags="S", seq=999),
        base / TCP(sport=50000, dport=443, flags="A", seq=1000) / Raw(first),
        base / TCP(sport=50000, dport=443, flags="PA", seq=1000 + len(first)) / Raw(second),
    ]

    events = [e for pkt in packets for e in process_packet(pkt, tcp=tracker)]

    assert len(events) == 1
    assert events[0].hostname == "chatgpt.com"
    assert events[0].detection_method == "tls_sni"
    assert events[0].client_type == "browser"
