"""Tracks byte volume on detected LLM connections as a proxy for token usage.

Encrypted traffic hides token counts, but the bytes a client uploads roughly
track prompt size and the bytes it downloads roughly track response size. Once
the detector sees a TLS or QUIC handshake to an LLM host, the connection's
5-tuple is tracked here until it closes or goes idle.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet

from sensor.detector import ApiCallEvent

DEFAULT_IDLE_TIMEOUT_SECONDS = 300.0
DEFAULT_MAX_FLOWS = 10_000

# Detection methods that identify a real connection. DNS queries don't.
FLOW_METHODS = {"tls_sni": "tcp", "quic_sni": "udp"}

_TCP_FIN = 0x01
_TCP_RST = 0x04

FlowKey = tuple[str, str, int, str, int]


@dataclass
class FlowRecord:
    """Byte totals for one connection to an LLM provider."""

    start: str
    end: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    hostname: str
    provider: str
    usage_type: str
    bytes_up: int
    bytes_down: int
    packets: int

    def to_dict(self) -> dict:
        return {"record": "flow", **asdict(self)}


@dataclass
class _ActiveFlow:
    event: ApiCallEvent
    protocol: str
    start: float
    last_seen: float
    bytes_up: int = 0
    bytes_down: int = 0
    packets: int = 0
    fin_up: bool = False
    fin_down: bool = False


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _packet_tuple(pkt: Packet) -> tuple[str, str, int, str, int, int, int] | None:
    """Return (protocol, src, sport, dst, dport, ip_bytes, tcp_flags) for a packet."""
    if pkt.haslayer(IP):
        ip = pkt[IP]
    elif pkt.haslayer(IPv6):
        ip = pkt[IPv6]
    else:
        return None

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        return "tcp", ip.src, tcp.sport, ip.dst, tcp.dport, len(ip), int(tcp.flags)
    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        return "udp", ip.src, udp.sport, ip.dst, udp.dport, len(ip), 0
    return None


class FlowTracker:
    """Accumulates upload and download bytes for connections to LLM providers.

    Bytes are counted at the IP layer, so link-layer framing is excluded.
    Long-lived browser connections that sit idle past the timeout are closed
    and later traffic on them is not counted.
    """

    def __init__(
        self,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT_SECONDS,
        max_flows: int = DEFAULT_MAX_FLOWS,
    ) -> None:
        self.idle_timeout = idle_timeout
        self.max_flows = max_flows
        self._flows: dict[FlowKey, _ActiveFlow] = {}
        self._last_sweep = 0.0

    def observe(self, pkt: Packet, detected: list[ApiCallEvent]) -> list[FlowRecord]:
        """Count one packet and return any flows that finished because of it.

        Pass every packet, along with the events process_packet found in it
        before deduplication, so each connection starts tracking at its handshake.
        """
        parsed = _packet_tuple(pkt)
        if parsed is None:
            return []
        protocol, src, sport, dst, dport, size, flags = parsed
        now = float(pkt.time)
        finished = self._sweep(now)

        for event in detected:
            if FLOW_METHODS.get(event.detection_method) != protocol:
                continue
            key = (protocol, src, sport, dst, dport)
            if key not in self._flows:
                if len(self._flows) >= self.max_flows:
                    finished.append(self._evict_oldest())
                self._flows[key] = _ActiveFlow(event=event, protocol=protocol, start=now, last_seen=now)

        up_key = (protocol, src, sport, dst, dport)
        down_key = (protocol, dst, dport, src, sport)
        if up_key in self._flows:
            key, flow, upload = up_key, self._flows[up_key], True
        elif down_key in self._flows:
            key, flow, upload = down_key, self._flows[down_key], False
        else:
            return finished

        flow.packets += 1
        flow.last_seen = now
        if upload:
            flow.bytes_up += size
        else:
            flow.bytes_down += size

        if flags & _TCP_RST:
            finished.append(self._close(key))
        elif flags & _TCP_FIN:
            if upload:
                flow.fin_up = True
            else:
                flow.fin_down = True
            if flow.fin_up and flow.fin_down:
                finished.append(self._close(key))

        return finished

    def flush(self) -> list[FlowRecord]:
        """Close every open flow, for the end of a pcap or capture."""
        return [self._close(key) for key in list(self._flows)]

    def _sweep(self, now: float) -> list[FlowRecord]:
        # Checking every flow on every packet is wasteful, so sweep at most every 10 seconds.
        if now - self._last_sweep < 10:
            return []
        self._last_sweep = now
        idle = [k for k, f in self._flows.items() if now - f.last_seen > self.idle_timeout]
        return [self._close(k) for k in idle]

    def _evict_oldest(self) -> FlowRecord:
        oldest = min(self._flows, key=lambda k: self._flows[k].last_seen)
        return self._close(oldest)

    def _close(self, key: FlowKey) -> FlowRecord:
        flow = self._flows.pop(key)
        event = flow.event
        return FlowRecord(
            start=_iso(flow.start),
            end=_iso(flow.last_seen),
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            dst_port=event.dst_port,
            protocol=flow.protocol,
            hostname=event.hostname,
            provider=event.provider,
            usage_type=event.usage_type,
            bytes_up=flow.bytes_up,
            bytes_down=flow.bytes_down,
            packets=flow.packets,
        )
