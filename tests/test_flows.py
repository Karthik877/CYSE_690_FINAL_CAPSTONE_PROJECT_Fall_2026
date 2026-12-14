from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from sensor.detector import process_packet
from sensor.flows import FlowTracker
from tests.test_detector import build_client_hello

CLIENT, SERVER = "10.0.0.5", "1.2.3.4"


def pkt(t, src, dst, sport, dport, payload=b"", flags="A"):
    p = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags) / Raw(load=payload)
    p.time = t
    return p


def up(t, size=0, flags="A"):
    return pkt(t, CLIENT, SERVER, 50000, 443, b"x" * size, flags)


def down(t, size=0, flags="A"):
    return pkt(t, SERVER, CLIENT, 443, 50000, b"x" * size, flags)


def feed(tracker, packets):
    finished = []
    for p in packets:
        finished.extend(tracker.observe(p, process_packet(p)))
    return finished


def test_counts_bytes_in_each_direction_until_both_sides_close():
    hello = pkt(1000.0, CLIENT, SERVER, 50000, 443, build_client_hello(b"api.openai.com"))
    tracker = FlowTracker()

    finished = feed(tracker, [
        hello,
        up(1000.1, 2000),
        down(1000.2, 5000),
        down(1000.3, 5000),
        up(1001.0, flags="FA"),
    ])
    assert finished == []

    finished = feed(tracker, [down(1001.1, flags="FA")])

    assert len(finished) == 1
    flow = finished[0]
    assert flow.provider == "openai"
    assert flow.src_ip == CLIENT
    assert flow.protocol == "tcp"
    # IP-layer bytes: 20 byte IP header + 20 byte TCP header on every packet.
    assert flow.bytes_up == len(hello[IP]) + (2000 + 40) + 40
    assert flow.bytes_down == 2 * (5000 + 40) + 40
    assert flow.packets == 6


def test_ignores_connections_without_an_llm_handshake():
    tracker = FlowTracker()

    finished = feed(tracker, [up(1000.0, 500), down(1000.1, 500)])

    assert finished == []
    assert tracker.flush() == []


def test_rst_closes_the_flow():
    tracker = FlowTracker()
    feed(tracker, [pkt(1000.0, CLIENT, SERVER, 50000, 443, build_client_hello(b"claude.ai"))])

    finished = feed(tracker, [down(1000.5, flags="R")])

    assert [f.provider for f in finished] == ["anthropic"]
    assert finished[0].usage_type == "web"


def test_idle_flows_are_reported_after_timeout():
    tracker = FlowTracker(idle_timeout=60)
    feed(tracker, [pkt(1000.0, CLIENT, SERVER, 50000, 443, build_client_hello(b"api.openai.com"))])

    # Any later packet, even on an unrelated connection, lets the tracker notice the idle flow.
    unrelated = pkt(1100.0, CLIENT, "9.9.9.9", 50001, 443, b"x")
    finished = feed(tracker, [unrelated])

    assert [f.provider for f in finished] == ["openai"]


def test_flush_reports_open_flows():
    tracker = FlowTracker()
    feed(tracker, [
        pkt(1000.0, CLIENT, SERVER, 50000, 443, build_client_hello(b"api.openai.com")),
        down(1000.1, 3000),
    ])

    flows = tracker.flush()

    assert len(flows) == 1
    assert flows[0].bytes_down == 3040
    assert tracker.flush() == []


def test_max_flows_evicts_least_recently_seen():
    tracker = FlowTracker(max_flows=1)
    first = pkt(1000.0, CLIENT, SERVER, 50000, 443, build_client_hello(b"api.openai.com"))
    second = pkt(1000.1, CLIENT, SERVER, 50001, 443, build_client_hello(b"api.anthropic.com"))

    finished = feed(tracker, [first, second])

    assert [f.provider for f in finished] == ["openai"]
    assert [f.provider for f in tracker.flush()] == ["anthropic"]
