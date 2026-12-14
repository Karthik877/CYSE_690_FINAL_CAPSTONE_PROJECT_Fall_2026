"""Confirms DNS lookups with a connection, so a lookup nobody used isn't reported as a visit.

Browsers look up hostnames a page might need before anyone clicks (DNS prefetch),
so a lookup of chatgpt.com doesn't mean anyone visited it. On simulated traffic
every false report the sensor made was such a prefetch, and end to end they
raised false positives from 0% to 11.2%, because a provider that was only looked
up counts as new and as a switch.

DnsConfirmer reads the DNS answers for LLM hostnames, which say which addresses
each name resolved to for each machine, and watches that machine's traffic to
those addresses. A lookup counts as a visit only if the machine sends traffic to
one of them within the window after it. Addresses are remembered for an hour,
not only from the lookup being checked: on a real capture, a browser that already
had chatgpt.com's address cached looked up only its HTTPS record, which carries
no address, and kept using a connection opened earlier. Matching by address
rather than by the hostname in the TLS handshake also keeps Encrypted Client
Hello (ECH) visits, whose handshake hides the name and whose DNS lookup is the
only place it shows.

Limits: a connection opened and never used (a browser "preconnect") still
confirms a lookup, and a provider behind a shared CDN address can be confirmed
by traffic to another site on an address it shared within the last hour. The
sensor must see DNS answers, not only queries; a capture that only has
outbound traffic confirms nothing, so turn confirmation off there.
"""

from __future__ import annotations

from collections import OrderedDict, deque

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import TCP, UDP
from scapy.packet import Packet

from sensor.detector import ApiCallEvent, _addresses
from sensor.providers import classify_hostname

DEFAULT_CONFIRM_SECONDS = 10.0
# How long an answered address stays linked to its hostname. Longer than typical DNS
# lifetimes, since browsers keep using a connection after the answer has expired.
ANSWER_MAX_AGE_SECONDS = 3600.0
MAX_ENTRIES = 65536
DNS_PORT = 53
ADDRESS_TYPES = {1, 28}  # A and AAAA


def _hostname(name: bytes | str) -> str:
    text = name.decode("ascii", errors="ignore") if isinstance(name, bytes) else name
    return text.rstrip(".").lower()


class DnsConfirmer:
    """Tracks DNS answers for LLM hostnames and the connections that follow them, per client machine."""

    def __init__(self, window_seconds: float = DEFAULT_CONFIRM_SECONDS, max_entries: int = MAX_ENTRIES,
                 answer_max_age: float = ANSWER_MAX_AGE_SECONDS) -> None:
        self.window_seconds = window_seconds
        self.max_entries = max_entries
        self.answer_max_age = answer_max_age
        # (client IP, answered address) -> {hostname: time of the latest answer}
        self._answers: OrderedDict[tuple[str, str], dict[str, float]] = OrderedDict()
        # (client IP, hostname) -> times of connections to one of its answered addresses
        self._connections: OrderedDict[tuple[str, str], deque] = OrderedDict()

    def _remember(self, table: OrderedDict, key: tuple, value) -> None:
        table[key] = value
        table.move_to_end(key)
        if len(table) > self.max_entries:
            table.popitem(last=False)

    def observe(self, pkt: Packet) -> None:
        """Look at one packet: a DNS answer for an LLM hostname, or a connection to an answered address."""
        addrs = _addresses(pkt)
        if addrs is None:
            return
        src, dst = addrs
        ts = float(pkt.time)
        if pkt.haslayer(DNS) and pkt[DNS].qr == 1:
            self._answer(pkt[DNS], client=dst, ts=ts)
            return
        if not (pkt.haslayer(TCP) or pkt.haslayer(UDP)):
            return
        layer = pkt[TCP] if pkt.haslayer(TCP) else pkt[UDP]
        if layer.dport == DNS_PORT:
            return
        names = self._answers.get((src, dst))
        if not names:
            return
        for hostname, answered in names.items():
            if 0 <= ts - answered <= self.answer_max_age:
                times = self._connections.get((src, hostname))
                if times is None:
                    times = deque()
                # A tenth of a second apart is close enough for windows of seconds, and only
                # recent ones matter: a held lookup is decided once its window has passed.
                if not times or ts - times[-1] >= 0.1:
                    times.append(ts)
                while ts - times[0] > 3 * self.window_seconds:
                    times.popleft()
                self._remember(self._connections, (src, hostname), times)

    def _answer(self, dns: DNS, client: str, ts: float) -> None:
        if not dns.haslayer(DNSQR) or not dns[DNSQR].qname:
            return
        hostname = _hostname(dns[DNSQR].qname)
        if classify_hostname(hostname) is None:
            return
        for rr in dns.an or []:
            if getattr(rr, "type", None) in ADDRESS_TYPES and isinstance(rr.rdata, str):
                names = self._answers.get((client, rr.rdata), {})
                names[hostname] = ts
                self._remember(self._answers, (client, rr.rdata), names)

    def confirmed(self, event: ApiCallEvent, event_time: float, until: float | None = None) -> bool:
        """Whether the machine connected to an address the lookup's hostname resolved to, within the window.

        until ends the window early, at the start of the next visit, so a later visit's
        connection doesn't confirm an earlier lookup.
        """
        end = event_time + self.window_seconds if until is None else min(until, event_time + self.window_seconds)
        times = self._connections.get((event.src_ip, _hostname(event.hostname)))
        return times is not None and any(event_time <= t <= end for t in times)
