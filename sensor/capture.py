"""Packet sources for the sensor: a pcap file for offline analysis, or a live interface."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from datetime import datetime

from scapy.packet import Packet
from scapy.utils import PcapReader
from scapy.sendrecv import sniff

from sensor.detector import ApiCallEvent, process_packet
from sensor.dns_confirm import DnsConfirmer
from sensor.flows import FlowRecord, FlowTracker
from sensor.quic import QuicSniTracker
from sensor.tcp_stream import TcpHelloTracker

DEFAULT_DEDUP_WINDOW_SECONDS = 5.0


HANDSHAKE_METHODS = {"tls_sni", "quic_sni"}


class EventDeduplicator:
    """Reports one event per (src_ip, provider) per window, preferring the TLS or QUIC handshake over the DNS lookup.

    With a DnsConfirmer, a DNS lookup no handshake replaced is held until the
    confirmation window has passed and reported only if the machine connected to
    an address the name resolved to; otherwise it is dropped and counted in
    unconfirmed_dns. Lookups at least a dedup window apart are held separately,
    since the confirmation window is longer than the dedup window and a second
    visit can start while the first lookup is still held. Each is confirmed only
    by a connection made before the next lookup or handshake for that source and
    provider, so a prefetch can't borrow the connection of a visit that follows it.
    """

    def __init__(self, window_seconds: float = DEFAULT_DEDUP_WINDOW_SECONDS,
                 confirmer: DnsConfirmer | None = None) -> None:
        self.window_seconds = window_seconds
        self.confirmer = confirmer
        self.hold_seconds = max(window_seconds, confirmer.window_seconds) if confirmer else window_seconds
        self.unconfirmed_dns = 0
        self._last_emitted: dict[tuple[str, str], float] = {}
        # Per source and provider, held lookups in time order: [time, event, end of its confirmation window].
        self._pending_dns: dict[tuple[str, str], list[list]] = {}

    def _cap(self, key: tuple[str, str], visit_start: float) -> None:
        """A new visit started: earlier held lookups can only be confirmed by connections before it."""
        for entry in self._pending_dns.get(key, []):
            entry[2] = min(entry[2], visit_start)

    def push(self, event: ApiCallEvent) -> list[ApiCallEvent]:
        """Take a detection and return the events now ready to report."""
        if self.hold_seconds <= 0:
            return [event]
        key = (event.src_ip, event.provider)
        ts = datetime.fromisoformat(event.timestamp).timestamp()
        released = self.release(ts)
        last = self._last_emitted.get(key)
        if last is not None and 0 <= ts - last < self.window_seconds:
            return released
        pending = self._pending_dns.get(key, [])
        if event.detection_method not in HANDSHAKE_METHODS:
            # Within a window of the last held lookup, it's the same visit.
            if not pending or ts - pending[-1][0] >= self.window_seconds:
                self._cap(key, ts)
                self._pending_dns.setdefault(key, []).append([ts, event, ts + self.hold_seconds])
            return released
        # The handshake replaces the lookup that started its visit; earlier ones are decided on their own.
        merged = [p for p in pending if ts - p[0] < self.window_seconds]
        kept = [p for p in pending if ts - p[0] >= self.window_seconds]
        self._pending_dns[key] = kept
        self._cap(key, merged[0][0] if merged else ts)
        if not kept:
            self._pending_dns.pop(key, None)
        self._last_emitted[key] = max(ts, self._last_emitted.get(key, ts))
        return released + [event]

    def release(self, now: float) -> list[ApiCallEvent]:
        """Report held DNS events whose window has passed without a handshake (and, if confirming, with a connection)."""
        due = []
        for key, pending in list(self._pending_dns.items()):
            while pending and now - pending[0][0] >= self.hold_seconds:
                due.append((key, *pending.pop(0)))
            if not pending:
                del self._pending_dns[key]
        released = []
        for key, ts, event, end in sorted(due, key=lambda d: d[1]):
            if self.confirmer is not None and not self.confirmer.confirmed(event, ts, end):
                self.unconfirmed_dns += 1
                continue
            last = self._last_emitted.get(key)
            if last is not None and 0 <= ts - last < self.window_seconds:
                continue
            self._last_emitted[key] = ts if last is None else max(last, ts)
            released.append(event)
        return released

    def flush(self) -> list[ApiCallEvent]:
        """Report every held DNS event, at the end of a capture."""
        return self.release(float("inf"))

    def filter(self, events: Iterable[ApiCallEvent]) -> Iterator[ApiCallEvent]:
        for event in events:
            yield from self.push(event)
        yield from self.flush()


def events_from_pcap(
    pcap_path: str,
    dedup_window: float = DEFAULT_DEDUP_WINDOW_SECONDS,
    flows: FlowTracker | None = None,
    on_flow: Callable[[FlowRecord], None] | None = None,
    confirm_dns: bool = True,
) -> Iterator[ApiCallEvent]:
    """Yield deduplicated events. With a FlowTracker, finished flows go to on_flow.

    With confirm_dns, a DNS lookup is only reported if a connection to its answer follows (sensor/dns_confirm.py).
    """
    confirmer = DnsConfirmer() if confirm_dns else None
    dedup = EventDeduplicator(dedup_window, confirmer)
    quic = QuicSniTracker()
    tcp = TcpHelloTracker()
    with PcapReader(pcap_path) as reader:
        for pkt in reader:
            if confirmer is not None:
                confirmer.observe(pkt)
            detected = process_packet(pkt, quic, tcp)
            if flows is not None:
                _emit(flows.observe(pkt, detected), on_flow)
            yield from dedup.release(float(pkt.time))
            for event in detected:
                yield from dedup.push(event)
    yield from dedup.flush()
    if flows is not None:
        _emit(flows.flush(), on_flow)


def live_capture(
    iface: str,
    on_event: Callable[[ApiCallEvent], None],
    packet_count: int = 0,
    dedup_window: float = DEFAULT_DEDUP_WINDOW_SECONDS,
    flows: FlowTracker | None = None,
    on_flow: Callable[[FlowRecord], None] | None = None,
    confirm_dns: bool = True,
) -> None:
    """Sniff live traffic, calling on_event as each event is found. packet_count=0 runs until interrupted."""
    confirmer = DnsConfirmer() if confirm_dns else None
    dedup = EventDeduplicator(dedup_window, confirmer)
    quic = QuicSniTracker()
    tcp = TcpHelloTracker()

    def _handle(pkt: Packet) -> None:
        if confirmer is not None:
            confirmer.observe(pkt)
        detected = process_packet(pkt, quic, tcp)
        if flows is not None:
            _emit(flows.observe(pkt, detected), on_flow)
        ready = dedup.release(float(pkt.time))
        for event in detected:
            ready += dedup.push(event)
        for event in ready:
            on_event(event)

    try:
        sniff(iface=iface, prn=_handle, store=False, count=packet_count)
    finally:
        for event in dedup.flush():
            on_event(event)
        if flows is not None:
            _emit(flows.flush(), on_flow)


def _emit(records: list[FlowRecord], on_flow: Callable[[FlowRecord], None] | None) -> None:
    if on_flow is not None:
        for record in records:
            on_flow(record)
