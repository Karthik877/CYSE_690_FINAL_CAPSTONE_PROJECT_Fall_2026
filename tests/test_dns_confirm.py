"""DNS lookups count as visits only when the machine connects to the address they resolved to."""

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from sensor.capture import events_from_pcap
from sensor.packet_sim import client_hello_record

CLIENT = "10.0.0.5"
OTHER = "10.0.0.6"
RESOLVER = "192.0.2.53"
CHATGPT_IP = "104.18.32.47"
T0 = 1_790_000_000.0


def at(pkt, seconds):
    pkt.time = T0 + seconds
    return pkt


def query(seconds, host="chatgpt.com", client=CLIENT, qtype=1):
    return at(Ether() / IP(src=client, dst=RESOLVER) / UDP(sport=5353, dport=53)
              / DNS(id=7, rd=1, qd=DNSQR(qname=host, qtype=qtype)), seconds)


def answer(seconds, host="chatgpt.com", address=CHATGPT_IP, client=CLIENT, qtype=1):
    records = [DNSRR(rrname=host, type=1, ttl=300, rdata=address)] if address else []
    return at(Ether() / IP(src=RESOLVER, dst=client) / UDP(sport=53, dport=5353)
              / DNS(id=7, qr=1, rd=1, ra=1, qd=DNSQR(qname=host, qtype=qtype), an=records), seconds)


def connect(seconds, address=CHATGPT_IP, client=CLIENT, payload=b""):
    pkt = Ether() / IP(src=client, dst=address) / TCP(sport=50000, dport=443, flags="S" if not payload else "PA")
    return at(pkt / Raw(load=payload) if payload else pkt, seconds)


def detected(tmp_path, packets, **kwargs):
    path = tmp_path / "capture.pcap"
    wrpcap(str(path), packets)
    return [(e.src_ip, e.hostname, e.detection_method) for e in events_from_pcap(str(path), **kwargs)]


def test_a_visit_after_the_lookup_is_reported(tmp_path):
    assert detected(tmp_path, [query(0), answer(0.01), connect(0.05)]) == [(CLIENT, "chatgpt.com", "dns_query")]


def test_a_prefetch_is_dropped(tmp_path):
    assert detected(tmp_path, [query(0), answer(0.01)]) == []
    # Unless confirmation is off.
    assert detected(tmp_path, [query(0), answer(0.01)], confirm_dns=False) == [(CLIENT, "chatgpt.com", "dns_query")]


def test_the_connection_must_go_to_an_answered_address_soon_after(tmp_path):
    assert detected(tmp_path, [query(0), answer(0.01), connect(0.05, address="198.51.100.9")]) == []
    assert detected(tmp_path, [query(0), answer(0.01), connect(15)]) == []


def test_another_machine_connecting_doesnt_confirm(tmp_path):
    assert detected(tmp_path, [query(0), answer(0.01), connect(0.05, client=OTHER)]) == []


def test_ech_visits_are_kept(tmp_path):
    # Encrypted Client Hello: the handshake names a public front, so only DNS shows chatgpt.com.
    hello = client_hello_record("cloudflare-ech.com")
    packets = [query(0), answer(0.01), connect(0.04), connect(0.05, payload=hello)]
    assert detected(tmp_path, packets) == [(CLIENT, "chatgpt.com", "dns_query")]


def test_an_address_answered_earlier_confirms_a_later_lookup(tmp_path):
    # As on a real capture: the address was cached, so the browser asked only for the
    # HTTPS record, which carries no address, and used a connection it already had.
    packets = [query(0), answer(0.01), connect(0.05),
               query(600, qtype=65), answer(600.01, address=None, qtype=65), connect(601, payload=b"x" * 200)]
    assert [e[2] for e in detected(tmp_path, packets)] == ["dns_query", "dns_query"]


def test_answers_older_than_an_hour_dont_confirm(tmp_path):
    packets = [query(0), answer(0.01), connect(0.05),
               query(4000, qtype=65), answer(4000.01, address=None, qtype=65), connect(4001, payload=b"x" * 200)]
    assert len(detected(tmp_path, packets)) == 1


def test_a_handshake_naming_the_site_still_replaces_the_lookup(tmp_path):
    packets = [query(0), answer(0.01), connect(0.05, payload=client_hello_record("chatgpt.com"))]
    assert detected(tmp_path, packets) == [(CLIENT, "chatgpt.com", "tls_sni")]


def test_two_visits_a_few_seconds_apart_are_both_reported(tmp_path):
    # Longer apart than the 5-second dedup window but within the 10-second confirmation window.
    packets = [query(0), answer(0.01), connect(0.05), query(8), answer(8.01), connect(8.05)]
    assert [e[2] for e in detected(tmp_path, packets)] == ["dns_query", "dns_query"]


def test_a_prefetch_cant_borrow_the_next_visits_connection(tmp_path):
    # A prefetch, then a real visit 7 seconds later: only the visit counts.
    packets = [query(0), answer(0.01), query(7), answer(7.01), connect(7.05)]
    assert len(detected(tmp_path, packets)) == 1
    hello = client_hello_record("chatgpt.com")
    packets = [query(0), answer(0.01), query(7), answer(7.01), connect(7.05, payload=hello)]
    assert detected(tmp_path, packets) == [(CLIENT, "chatgpt.com", "tls_sni")]
