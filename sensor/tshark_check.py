"""Cross-checks the sensor's packet parsing against Wireshark's tshark.

The sensor reads hostnames from DNS queries, TLS ClientHellos, and QUIC
Initials with its own parsers (sensor/tls.py, sensor/quic.py). tshark has
independent parsers for the same protocols, including QUIC Initial decryption
and reassembly of ClientHellos split across packets. Running both on one pcap
and comparing every hostname each one finds, LLM or not, checks the sensor's
parsing against an implementation the team didn't write. That matters most for
simulated traffic, where the same team wrote both the packet generator and the
parser.

A hostname is compared as (source IP, detection method, hostname), counted
once per packet that reveals it.

Usage:
    python -m sensor.tshark_check capture.pcap [more.pcap ...]
    python -m sensor.sensor_eval --cross-check
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
from scapy.utils import PcapReader

from sensor.detector import extract_hostnames
from sensor.quic import QuicSniTracker
from sensor.tcp_stream import TcpHelloTracker

Finding = tuple[str, str, str]

TSHARK_FIELDS = (
    "ip.src",
    "ipv6.src",
    "frame.protocols",
    "tls.handshake.extensions_server_name",
    "dns.qry.name",
    "dns.flags.response",
)
TSHARK_FILTER = "tls.handshake.type == 1 || (dns && dns.flags.response == 0)"

DECODE_AS = (
    "udp.port==443,quic",
    "tcp.port==443,tls",
    "udp.port==53,dns",
)
"""tshark guesses protocols from port numbers, and a client's random source port can
collide with a registered one (54328 is Elasticsearch), so the well-known server
ports are pinned to the protocol they carry."""

_DEFAULT_PATHS = (
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
    "/Applications/Wireshark.app/Contents/MacOS/tshark",
    "/usr/bin/tshark",
    "/usr/local/bin/tshark",
)


class TsharkNotFound(RuntimeError):
    """tshark isn't installed or can't be found."""


def find_tshark() -> str:
    """Locate tshark: the TSHARK_PATH environment variable, then PATH, then common install folders."""
    candidates = [os.environ.get("TSHARK_PATH"), shutil.which("tshark"), *_DEFAULT_PATHS]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    raise TsharkNotFound(
        "tshark not found. Install Wireshark (tshark is included) or set TSHARK_PATH to tshark's location."
    )


def parse_tshark_output(text: str) -> Counter:
    """Turn tshark's tab-separated field output into findings."""
    findings: Counter = Counter()
    for line in text.splitlines():
        if not line.strip():
            continue
        cols = (line.split("\t") + [""] * len(TSHARK_FIELDS))[: len(TSHARK_FIELDS)]
        ip4, ip6, protocols, sni, qname, response = cols
        src = ip4 or ip6
        if qname and response in ("0", "False", "false"):
            findings[(src, "dns_query", qname.rstrip("."))] += 1
        elif sni:
            method = "quic_sni" if "quic" in protocols.split(":") else "tls_sni"
            findings[(src, method, sni)] += 1
    return findings


def tshark_hostnames(pcap: str | Path, tshark: str | None = None) -> Counter:
    """Hostnames tshark finds in a pcap."""
    cmd = [tshark or find_tshark(), "-r", str(pcap), "-n", "-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
    for rule in DECODE_AS:
        cmd += ["-d", rule]
    for name in TSHARK_FIELDS:
        cmd += ["-e", name]
    cmd += ["-Y", TSHARK_FILTER]
    completed = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return parse_tshark_output(completed.stdout)


def sensor_hostnames(pcap: str | Path) -> Counter:
    """Hostnames the sensor's own parsers find in a pcap."""
    findings: Counter = Counter()
    quic = QuicSniTracker()
    tcp = TcpHelloTracker()
    with PcapReader(str(pcap)) as reader:
        for pkt in reader:
            if pkt.haslayer(IP):
                src = pkt[IP].src
            elif pkt.haslayer(IPv6):
                src = pkt[IPv6].src
            else:
                continue
            for method, hostname, _, _ in extract_hostnames(pkt, quic, tcp):
                findings[(src, method, hostname)] += 1
    return findings


@dataclass
class CrossCheck:
    pcap: str
    agreed: int = 0
    sensor_only: Counter = field(default_factory=Counter)
    tshark_only: Counter = field(default_factory=Counter)

    @property
    def total(self) -> int:
        return self.agreed + sum(self.sensor_only.values()) + sum(self.tshark_only.values())

    @property
    def agreement(self) -> float:
        return self.agreed / self.total if self.total else 1.0

    @property
    def matches(self) -> bool:
        return not self.sensor_only and not self.tshark_only


def compare(pcap: str, sensor: Counter, tshark: Counter) -> CrossCheck:
    return CrossCheck(
        pcap=pcap,
        agreed=sum((sensor & tshark).values()),
        sensor_only=sensor - tshark,
        tshark_only=tshark - sensor,
    )


def cross_check(pcap: str | Path, tshark: str | None = None) -> CrossCheck:
    """Run the sensor's parsers and tshark on one pcap and compare their findings."""
    return compare(str(pcap), sensor_hostnames(pcap), tshark_hostnames(pcap, tshark))


def describe(check: CrossCheck, limit: int = 5) -> str:
    lines = [
        f"{Path(check.pcap).name}: {check.agreed:,} agreed, "
        f"{sum(check.sensor_only.values()):,} sensor only, {sum(check.tshark_only.values()):,} tshark only "
        f"({check.agreement:.1%} agreement)"
    ]
    for label, diff in (("sensor only", check.sensor_only), ("tshark only", check.tshark_only)):
        for (src, method, hostname), n in diff.most_common(limit):
            lines.append(f"    {label}: {n} x {method} {hostname} from {src}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare the sensor's hostname extraction with tshark")
    parser.add_argument("pcaps", nargs="+")
    parser.add_argument("--tshark", help="Path to tshark (default: search TSHARK_PATH, PATH, install folders)")
    args = parser.parse_args(argv)

    try:
        tshark = args.tshark or find_tshark()
    except TsharkNotFound as exc:
        parser.error(str(exc))

    all_match = True
    for pcap in args.pcaps:
        check = cross_check(pcap, tshark)
        all_match &= check.matches
        print(describe(check))
    return 0 if all_match else 1


if __name__ == "__main__":
    raise SystemExit(main())
