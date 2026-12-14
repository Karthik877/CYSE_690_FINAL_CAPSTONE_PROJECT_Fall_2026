"""Renders simulated LLM calls into network packets so the sensor can be measured.

sensor/simulate.py produces the sensor's output (events) directly, so it can
evaluate the behavior analytics but not the sensor. This module goes one level
lower: for each simulated call it writes the packets a browser or API client
would send, DNS lookups followed by a TLS ClientHello over TCP or a QUIC
Initial, so the real sensor can run on them. The simulated calls are the
ground truth the sensor's output is scored against (see sensor/sensor_eval.py).

A condition applies to a whole run and models a client setting or an evasion
technique:

    plain       DNS in the clear, about half the connections over HTTP/3
    http3_off   DNS in the clear, every connection over TLS on TCP
    doh         DNS sent encrypted to a DNS-over-HTTPS server, so no DNS queries
    ech         Encrypted Client Hello: hosts in ech_hosts show an outer SNI
    doh_ech     both of the above
    vpn         every packet inside an encrypted tunnel to one VPN server

Traps add traffic that is not LLM use, for measuring false positives: DNS
prefetches of LLM hosts with no visit, lookalike domains, and ordinary sites.
The resolver answers every lookup, A queries with the address the visit then
connects to, so the sensor can tell a prefetch from a visit (sensor/dns_confirm.py).

With templates="real" (the default), every handshake is a real ClientHello
recorded from a real program (tests/fixtures/client_hellos/), with only the SNI
rewritten: web visits use a browser's (Chrome, Edge, Firefox), API calls a
script's (the OpenAI and Anthropic SDKs, httpx, requests, curl), and each
simulated user keeps one browser and one script. As on a real network, a TCP
connection starts with a SYN and the ClientHello is cut into segments of at
most TCP_MSS bytes, so a browser's roughly 2 KB handshake spans two packets.
Only browsers use HTTP/3, and only with a real QUIC ClientHello for that
browser, since browsers send a different hello over QUIC than over TCP. The
fixtures have QUIC hellos from Firefox only, so Firefox users split their
visits between HTTP/3 and TCP while Chrome and Edge users stay on TCP. Each
Firefox HTTP/3 connection uses one of its real QUIC hellos, picked from the
user, the site, and the seed. templates="synthetic" keeps the small, generated
ClientHellos in one packet each, for testing the renderer's own logic.
"""

from __future__ import annotations

import json
import random
import struct
import zlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap

from sensor.detector import ApiCallEvent
from sensor.quic import QUIC_V1, client_initial_keys

CONDITIONS = ("plain", "http3_off", "doh", "ech", "doh_ech", "vpn")
TRAP_KINDS = ("prefetch", "lookalike", "normal")

DEFAULT_ECH_HOSTS = ("chatgpt.com", "perplexity.ai")
ECH_OUTER_SNI = "cloudflare-ech.com"
DOH_HOST = "cloudflare-dns.com"

RESOLVER_IP = "192.0.2.53"
DOH_IP = "192.0.2.10"
VPN_IP = "198.51.100.200"
VPN_PORT = 51820
CLIENT_MAC = "02:00:00:00:00:01"
GATEWAY_MAC = "02:00:00:00:00:fe"

PREFETCH_HOSTS = (
    "chatgpt.com",
    "claude.ai",
    "gemini.google.com",
    "perplexity.ai",
    "grok.com",
    "chat.deepseek.com",
)
LOOKALIKE_HOSTS = (
    "notchatgpt.com",
    "chatgpt.com.example.net",
    "myclaude.ai",
    "claude.ai-login.example.com",
    "gemini.google.com.example.org",
    "api-openai.example.com",
)
NORMAL_HOSTS = (
    "en.wikipedia.org",
    "github.com",
    "www.nytimes.com",
    "stackoverflow.com",
    "www.youtube.com",
    "docs.python.org",
    "mail.google.com",
    "www.microsoft.com",
)

DNS_QTYPES = (1, 28, 65)
CLIENT_HELLO_PADDING = 1600
QUIC_FRAME_TARGET = 1100
TCP_MSS = 1448

TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "client_hellos"
TEMPLATE_MODES = ("real", "synthetic")
BROWSER_MIX = {"chrome": 0.65, "edge": 0.20, "firefox": 0.15}
SCRIPT_MIX = {"openai-sdk": 0.35, "anthropic-sdk": 0.25, "python-httpx": 0.15, "python-requests": 0.15, "curl": 0.10}


@dataclass
class Trap:
    """Non-LLM traffic added on purpose; the sensor should not report it as LLM use."""

    kind: str
    src_ip: str
    timestamp: float
    hostname: str


@dataclass
class RenderedTraffic:
    condition: str
    calls: list[ApiCallEvent]
    traps: list[Trap]
    packets: list[Packet] = field(repr=False)


def client_hello_message(sni: str, padding: int = 0) -> bytes:
    """A TLS 1.3 ClientHello handshake message carrying sni, without the record header."""
    name = sni.encode("ascii")
    entry = b"\x00" + struct.pack(">H", len(name)) + name
    extensions = struct.pack(">HHH", 0x0000, len(entry) + 2, len(entry)) + entry
    if padding:
        extensions += struct.pack(">HH", 0x0015, padding) + b"\x00" * padding
    body = (
        b"\x03\x03"
        + b"\x00" * 32
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + struct.pack(">H", len(extensions))
        + extensions
    )
    return b"\x01" + struct.pack(">I", len(body))[1:] + body


def client_hello_record(sni: str, padding: int = 0) -> bytes:
    """A ClientHello wrapped in a TLS record, as sent at the start of a TCP connection."""
    message = client_hello_message(sni, padding)
    return b"\x16\x03\x01" + struct.pack(">H", len(message)) + message


def _varint(value: int) -> bytes:
    if value < 0x40:
        return bytes([value])
    return struct.pack(">H", 0x4000 | value)


def quic_initial(
    crypto_frames: list[tuple[int, bytes]],
    dcid: bytes,
    version: int = QUIC_V1,
    packet_number: int = 0,
) -> bytes:
    """A protected client Initial packet carrying the given (offset, data) CRYPTO frames."""
    keys = client_initial_keys(dcid, version)
    frames = b"".join(b"\x06" + _varint(off) + _varint(len(d)) + d for off, d in crypto_frames)
    frames += b"\x00" * max(0, QUIC_FRAME_TARGET - len(frames))

    pn = packet_number.to_bytes(4, "big")
    type_bits = 0b00 if version == QUIC_V1 else 0b01
    first = 0xC0 | (type_bits << 4) | 0x03
    length = len(pn) + len(frames) + 16
    header = (
        bytes([first]) + struct.pack(">I", version)
        + bytes([len(dcid)]) + dcid + b"\x00"
        + b"\x00"
        + struct.pack(">H", 0x4000 | length) + pn
    )
    nonce = bytes(a ^ b for a, b in zip(keys.iv, packet_number.to_bytes(12, "big")))
    ciphertext = AESGCM(keys.key).encrypt(nonce, frames, header)

    pn_offset = len(header) - 4
    packet = bytearray(header + ciphertext)
    sample = bytes(packet[pn_offset + 4:pn_offset + 20])
    encryptor = Cipher(algorithms.AES(keys.hp), modes.ECB()).encryptor()
    mask = encryptor.update(sample) + encryptor.finalize()
    packet[0] ^= mask[0] & 0x0F
    for i in range(4):
        packet[pn_offset + i] ^= mask[1 + i]
    return bytes(packet)


def with_sni(record: bytes, hostname: str) -> bytes:
    """A copy of a ClientHello record with its SNI replaced by hostname and every length updated."""
    if record[:1] != b"\x16":
        raise ValueError("not a TLS handshake record")
    message = record[5:5 + struct.unpack(">H", record[3:5])[0]]
    if message[:1] != b"\x01":
        raise ValueError("not a ClientHello")
    body = message[4:4 + int.from_bytes(message[1:4], "big")]
    pos = 2 + 32
    pos += 1 + body[pos]
    pos += 2 + struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 1 + body[pos]
    head = body[:pos]
    ext_end = pos + 2 + struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2
    name = hostname.encode("ascii")
    entry = b"\x00" + struct.pack(">H", len(name)) + name
    extensions = b""
    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack(">HH", body[pos:pos + 4])
        ext_body = body[pos + 4:pos + 4 + ext_len]
        if ext_type == 0x0000:
            ext_body = struct.pack(">H", len(entry)) + entry
        extensions += struct.pack(">HH", ext_type, len(ext_body)) + ext_body
        pos += 4 + ext_len
    new_body = head + struct.pack(">H", len(extensions)) + extensions
    new_message = b"\x01" + len(new_body).to_bytes(3, "big") + new_body
    return record[:3] + struct.pack(">H", len(new_message)) + new_message


@lru_cache(maxsize=4)
def load_templates(directory: str = str(TEMPLATE_DIR)) -> dict[str, dict]:
    """Real ClientHellos from a fixture folder.

    "browser" and "script" map each client name to its TCP ClientHello record;
    "quic" maps a browser name to its real QUIC ClientHello records.
    """
    folder = Path(directory)
    manifest_path = folder / "manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(
            f"No ClientHello templates at {folder}; run tests/fixtures/client_hellos/collect.py "
            "or render with templates='synthetic'"
        )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    templates: dict[str, dict] = {"browser": {}, "script": {}, "quic": {}}
    for client in manifest["clients"]:
        templates.setdefault(client["client_type"], {})[client["client"]] = (folder / client["file"]).read_bytes()
    for client in manifest.get("quic_clients", []):
        records = templates["quic"].setdefault(client["browser"], ())
        templates["quic"][client["browser"]] = records + ((folder / client["file"]).read_bytes(),)
    return templates


def server_ip(hostname: str) -> str:
    """A stable documentation-range address for a hostname."""
    return f"203.0.113.{zlib.crc32(hostname.encode()) % 200 + 20}"


def _timestamp(event: ApiCallEvent) -> float:
    return datetime.fromisoformat(event.timestamp).timestamp()


def _matches_any(hostname: str, patterns: Iterable[str]) -> bool:
    return any(hostname == p or hostname.endswith("." + p) for p in patterns)


class _Renderer:
    def __init__(
        self,
        condition: str,
        rng: random.Random,
        http3_share: float,
        ech_hosts: tuple[str, ...],
        templates: dict[str, dict[str, bytes]] | None = None,
        seed: int = 690,
    ) -> None:
        if condition not in CONDITIONS:
            raise ValueError(f"Unknown condition {condition!r}; expected one of {', '.join(CONDITIONS)}")
        self.templates = templates
        self.seed = seed
        self.condition = condition
        self.rng = rng
        self.http3_share = 0.0 if condition == "http3_off" else http3_share
        self.ech_hosts = ech_hosts
        self.doh = condition in ("doh", "doh_ech")
        self.ech = condition in ("ech", "doh_ech")
        self.doh_connected: set[str] = set()
        self.next_port: dict[str, int] = {}
        self.packets: list[tuple[float, Packet]] = []

    def _add(self, ts: float, pkt: Packet) -> None:
        pkt.time = ts
        self.packets.append((ts, pkt))

    def _ip(self, src: str, dst: str) -> Packet:
        return Ether(src=CLIENT_MAC, dst=GATEWAY_MAC) / IP(src=src, dst=dst)

    def _port(self) -> int:
        return self.rng.randint(49152, 65535)

    def _connection_port(self, src: str) -> int:
        """A source port for a new connection, stepping through the ephemeral range like an OS does.

        Random ports would occasionally repeat a (source, port, server) tuple,
        which tshark rightly reads as a retransmission of the earlier connection.
        """
        port = self.next_port.get(src) or self._port()
        self.next_port[src] = 49152 + (port - 49152 + self.rng.randint(1, 7)) % (65536 - 49152)
        return port

    def client_for(self, src: str, usage_type: str) -> str | None:
        """The program a user makes this kind of call with: one browser for web use, one script for API use."""
        if self.templates is None:
            return None
        kind, mix = ("browser", BROWSER_MIX) if usage_type == "web" else ("script", SCRIPT_MIX)
        names = self.templates.get(kind, {})
        available = {name: weight for name, weight in mix.items() if name in names} or {name: 1.0 for name in names}
        if not available:
            raise ValueError(f"No {kind} ClientHello templates available")
        pick = random.Random(f"{self.seed}:client:{src}:{kind}")
        return pick.choices(list(available), weights=list(available.values()))[0]

    def _hello(self, src: str, usage_type: str, sni: str, hostname: str = "") -> tuple[bytes, bytes | None]:
        """The TCP ClientHello record to send, and the QUIC one if this client can use HTTP/3."""
        client = self.client_for(src, usage_type)
        if client is None:
            record = client_hello_record(sni, padding=CLIENT_HELLO_PADDING)
            return record, record
        kind = "browser" if usage_type == "web" else "script"
        record = with_sni(self.templates[kind][client], sni)
        quic = self.templates.get("quic", {}).get(client, ()) if kind == "browser" else ()
        if not quic:
            return record, None
        pick = random.Random(f"{self.seed}:quic:{src}:{hostname}").randrange(len(quic))
        return record, with_sni(quic[pick], sni)

    def visit(self, src: str, ts: float, hostname: str, connect: bool = True, usage_type: str = "web") -> None:
        """Packets for one visit: DNS lookups, then a TLS or QUIC handshake if connect."""
        if self.condition == "vpn":
            for i in range(3):
                payload = bytes(self.rng.getrandbits(8) for _ in range(148))
                self._add(ts + 0.01 * i, self._ip(src, VPN_IP) / UDP(sport=VPN_PORT, dport=VPN_PORT) / Raw(load=payload))
            return

        if self.doh:
            if src not in self.doh_connected:
                self.doh_connected.add(src)
                record, _ = self._hello(src, "web", DOH_HOST)
                self._tcp_hello(src, ts - 0.05, DOH_IP, record)
        else:
            sport = self._port()
            for i, qtype in enumerate(DNS_QTYPES):
                query = DNS(id=self.rng.getrandbits(16), rd=1, qd=DNSQR(qname=hostname, qtype=qtype))
                self._add(ts + 0.0002 * i, self._ip(src, RESOLVER_IP) / UDP(sport=sport, dport=53) / query)
                # The resolver's answer: the address the connection below goes to, for A queries.
                answer = [DNSRR(rrname=hostname, type=1, ttl=300, rdata=server_ip(hostname))] if qtype == 1 else []
                response = DNS(id=query.id, qr=1, rd=1, ra=1, qd=DNSQR(qname=hostname, qtype=qtype), an=answer)
                self._add(ts + 0.01 + 0.0002 * i, self._ip(RESOLVER_IP, src) / UDP(sport=53, dport=sport) / response)

        if not connect:
            return

        sni = ECH_OUTER_SNI if self.ech and _matches_any(hostname, self.ech_hosts) else hostname
        record, quic_record = self._hello(src, usage_type, sni, hostname)
        if quic_record is not None and self.rng.random() < self.http3_share:
            self._quic_hello(src, ts + 0.03, server_ip(hostname), quic_record[5:])
        else:
            self._tcp_hello(src, ts + 0.03, server_ip(hostname), record)

    def _tcp_hello(self, src: str, ts: float, dst: str, record: bytes) -> None:
        sport = self._connection_port(src)
        isn = self.rng.getrandbits(32)
        if self.templates is None:
            self._add(ts, self._ip(src, dst) / TCP(sport=sport, dport=443, flags="PA", seq=isn) / Raw(load=record))
            return
        self._add(ts - 0.01, self._ip(src, dst) / TCP(sport=sport, dport=443, flags="S", seq=isn))
        segments = [record[i:i + TCP_MSS] for i in range(0, len(record), TCP_MSS)]
        seq = (isn + 1) % 2**32
        for i, segment in enumerate(segments):
            flags = "PA" if i == len(segments) - 1 else "A"
            tcp = TCP(sport=sport, dport=443, flags=flags, seq=seq, ack=1)
            self._add(ts + 0.0002 * i, self._ip(src, dst) / tcp / Raw(load=segment))
            seq = (seq + len(segment)) % 2**32

    def _quic_hello(self, src: str, ts: float, dst: str, message: bytes) -> None:
        half = len(message) // 2
        dcid = bytes(self.rng.getrandbits(8) for _ in range(8))
        sport = self._connection_port(src)
        first = quic_initial([(half, message[half:])], dcid, packet_number=1)
        second = quic_initial([(0, message[:half])], dcid, packet_number=0)
        for i, datagram in enumerate((first, second)):
            self._add(ts + 0.001 * i, self._ip(src, dst) / UDP(sport=sport, dport=443) / Raw(load=datagram))

    def sorted_packets(self) -> list[Packet]:
        return [pkt for _, pkt in sorted(self.packets, key=lambda item: item[0])]


def render(
    calls: Iterable[ApiCallEvent],
    condition: str = "plain",
    seed: int = 690,
    http3_share: float = 0.5,
    ech_hosts: tuple[str, ...] = DEFAULT_ECH_HOSTS,
    trap_rate: float = 0.25,
    templates: str = "real",
) -> RenderedTraffic:
    """Render simulated calls, plus traps at trap_rate per call, into time-ordered packets.

    templates is "real" (recorded ClientHellos, segmented like real TCP) or "synthetic".
    """
    if templates not in TEMPLATE_MODES:
        raise ValueError(f"templates must be one of {', '.join(TEMPLATE_MODES)}")
    rng = random.Random(f"{seed}:packets:{condition}")
    loaded = load_templates() if templates == "real" else None
    renderer = _Renderer(condition, rng, http3_share, ech_hosts, loaded, seed)
    calls = sorted(calls, key=_timestamp)
    traps: list[Trap] = []

    for call in calls:
        renderer.visit(call.src_ip, _timestamp(call), call.hostname, usage_type=call.usage_type)

    trap_rng = random.Random(f"{seed}:traps")
    for call in calls:
        if trap_rng.random() >= trap_rate:
            continue
        kind = trap_rng.choice(TRAP_KINDS)
        ts = _timestamp(call) + trap_rng.uniform(30, 3600)
        hosts = {"prefetch": PREFETCH_HOSTS, "lookalike": LOOKALIKE_HOSTS, "normal": NORMAL_HOSTS}[kind]
        hostname = trap_rng.choice(hosts)
        traps.append(Trap(kind=kind, src_ip=call.src_ip, timestamp=ts, hostname=hostname))
        renderer.visit(call.src_ip, ts, hostname, connect=kind != "prefetch")

    return RenderedTraffic(
        condition=condition,
        calls=calls,
        traps=traps,
        packets=renderer.sorted_packets(),
    )


def write_pcap(traffic: RenderedTraffic, path: str) -> None:
    wrpcap(path, traffic.packets)
