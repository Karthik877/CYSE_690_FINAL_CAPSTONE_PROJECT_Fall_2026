"""Extracts LLM usage metadata from packets without decrypting the traffic.

Detection relies on three signals that survive encryption: the SNI hostname in a
TLS ClientHello over TCP, the SNI hostname in a QUIC (HTTP/3) Initial packet, and
DNS query names.

Events from a TLS or QUIC handshake also carry the client's JA4 fingerprint and
whether it looks like a browser or a script (see sensor/fingerprint.py). DNS
events leave both empty, since a DNS query doesn't show which program sent it.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime, timezone

from scapy.packet import Packet
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.dns import DNS, DNSQR

from sensor.fingerprint import Fingerprint, fingerprint
from sensor.providers import classify_hostname
from sensor.quic import QuicSniTracker
from sensor.tcp_stream import TcpHelloTracker
from sensor.tls import extract_sni

__all__ = ["ApiCallEvent", "extract_hostnames", "extract_sni", "process_packet"]


@dataclass
class ApiCallEvent:
    timestamp: str
    src_ip: str
    dst_ip: str
    dst_port: int
    hostname: str
    provider: str
    usage_type: str
    detection_method: str
    packet_bytes: int
    client_fingerprint: str = ""
    client_type: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _timestamp(pkt: Packet) -> str:
    return datetime.fromtimestamp(float(pkt.time), tz=timezone.utc).isoformat()


def _addresses(pkt: Packet) -> tuple[str, str] | None:
    if pkt.haslayer(IP):
        return pkt[IP].src, pkt[IP].dst
    if pkt.haslayer(IPv6):
        return pkt[IPv6].src, pkt[IPv6].dst
    return None


def extract_hostnames(
    pkt: Packet,
    quic: QuicSniTracker | None = None,
    tcp: TcpHelloTracker | None = None,
) -> list[tuple[str, str, int, Fingerprint | None]]:
    """Return (detection_method, hostname, dst_port, fingerprint) for every hostname the packet reveals, LLM or not.

    fingerprint is None for DNS queries, and for a handshake the fingerprint parser can't read.

    Pass the same QuicSniTracker and TcpHelloTracker for every packet in a
    stream so ClientHellos split across several QUIC packets or TCP segments
    can be reassembled. Without them, only ClientHellos that fit in one packet
    are seen; a TLS handshake is reported on the segment that completes it.
    """
    addrs = _addresses(pkt)
    if addrs is None:
        return []
    src_ip, dst_ip = addrs
    found: list[tuple[str, str, int, Fingerprint | None]] = []

    if pkt.haslayer(TCP):
        segment = pkt[TCP]
        payload = bytes(pkt["Raw"].load) if pkt.haslayer("Raw") else b""
        streams = tcp if tcp is not None else TcpHelloTracker()
        conn_key = (src_ip, segment.sport, dst_ip, segment.dport)
        is_syn = bool(segment.flags & 0x02) and not segment.flags & 0x10
        record = streams.feed(conn_key, segment.seq, payload, syn=is_syn)
        hostname = extract_sni(record) if record is not None else None
        if hostname:
            found.append(("tls_sni", hostname, segment.dport, fingerprint(record, "t")))

    if pkt.haslayer(DNS) and pkt[DNS].qr == 0 and pkt.haslayer(DNSQR):
        qname = pkt[DNSQR].qname
        if qname:
            hostname = qname.decode("ascii", errors="ignore").rstrip(".")
            found.append(("dns_query", hostname, pkt[UDP].dport if pkt.haslayer(UDP) else 0, None))

    elif pkt.haslayer(UDP) and pkt.haslayer("Raw"):
        udp = pkt[UDP]
        tracker = quic if quic is not None else QuicSniTracker()
        conn_key = (src_ip, udp.sport, dst_ip, udp.dport)
        record = tracker.feed_client_hello(conn_key, bytes(pkt["Raw"].load))
        hostname = extract_sni(record) if record is not None else None
        if hostname:
            found.append(("quic_sni", hostname, udp.dport, fingerprint(record, "q")))

    return found


def process_packet(
    pkt: Packet,
    quic: QuicSniTracker | None = None,
    tcp: TcpHelloTracker | None = None,
) -> list[ApiCallEvent]:
    """Inspect one packet and return any LLM API call events it reveals."""
    addrs = _addresses(pkt)
    if addrs is None:
        return []
    src_ip, dst_ip = addrs
    events: list[ApiCallEvent] = []

    for method, hostname, dst_port, client in extract_hostnames(pkt, quic, tcp):
        match = classify_hostname(hostname)
        if match:
            provider, usage_type = match
            events.append(ApiCallEvent(
                timestamp=_timestamp(pkt),
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                hostname=hostname,
                provider=provider,
                usage_type=usage_type,
                detection_method=method,
                packet_bytes=len(pkt),
                client_fingerprint=client.ja4 if client else "",
                client_type=client.client_type if client else "",
            ))

    return events
