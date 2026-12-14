"""Save real QUIC ClientHellos from the team's captures as test fixtures.

Browsers send different ClientHellos over QUIC than over TCP, so the TCP
fixtures that collect.py gathers can't stand in for them. collect.py's local
listener only speaks TCP; these come from team captures instead.

The captures were taken in a VirtualBox VM (one client, 10.0.2.15) running
Firefox: they contain Firefox's own background traffic
(detectportal.firefox.com, firefox.settings.services.mozilla.com), and the
main TCP fingerprint there shares its extension hash with tests'
firefox.bin. Firefox sends no GREASE, and neither do these hellos.

One hello is saved per distinct JA4, as a TLS record like the TCP fixtures,
and listed under "quic_clients" in manifest.json with Wireshark's JA4 for the
same capture when tshark is installed.

Usage: python -m tests.fixtures.client_hellos.extract_quic
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6
from scapy.utils import PcapReader

from sensor.fingerprint import ja4, parse_client_hello
from sensor.quic import QuicSniTracker

OUT = Path(__file__).parent
FIXTURES = OUT.parent
CAPTURES = ("consolidated.pcap", "grokandgpt.pcap")
CLIENT = "firefox"
VERSION = "Firefox, older release (team capture in a VirtualBox VM)"
TSHARK_PATHS = (r"C:\Program Files\Wireshark\tshark.exe",)


def quic_hellos(pcap: Path):
    """Yield every complete QUIC ClientHello in a capture, as a TLS record."""
    tracker = QuicSniTracker()
    for pkt in PcapReader(str(pcap)):
        if not pkt.haslayer(UDP) or pkt[UDP].dport != 443:
            continue
        ip = pkt[IP] if pkt.haslayer(IP) else pkt[IPv6]
        record = tracker.feed_client_hello((ip.src, pkt[UDP].sport, ip.dst, 443), bytes(pkt[UDP].payload))
        if record is not None:
            yield record


def _tshark() -> str | None:
    found = shutil.which("tshark")
    return found or next((p for p in TSHARK_PATHS if Path(p).exists()), None)


def wireshark_ja4s(pcap: Path) -> set[str]:
    """Every JA4 Wireshark computes for QUIC ClientHellos in a capture; empty without tshark."""
    tshark = _tshark()
    if tshark is None:
        return set()
    result = subprocess.run(
        [tshark, "-r", str(pcap), "-Y", "quic and tls.handshake.type == 1", "-T", "fields", "-e", "tls.handshake.ja4"],
        capture_output=True, text=True, check=False,
    )
    return {line.strip() for line in result.stdout.splitlines() if line.strip()}


def main() -> int:
    found: dict[str, tuple[bytes, str, str]] = {}
    for name in CAPTURES:
        for record in quic_hellos(FIXTURES / name):
            hello = parse_client_hello(record)
            if hello is not None:
                found.setdefault(ja4(hello, "q"), (record, name, hello.sni))

    wireshark = {name: wireshark_ja4s(FIXTURES / name) for name in CAPTURES}
    entries = []
    for fingerprint, (record, source, sni) in sorted(found.items(), key=lambda f: f[0]):
        extensions = int(fingerprint[6:8])
        path = OUT / f"{CLIENT}-quic-{extensions}.bin"
        path.write_bytes(record)
        entries.append({
            "file": path.name,
            "client": path.stem,
            "client_type": "browser",
            "browser": CLIENT,
            "version": VERSION,
            "sni": sni,
            "bytes": len(record),
            "source": f"tests/fixtures/{source}",
            "ja4_wireshark": fingerprint if fingerprint in wireshark[source] else "",
        })
        print(f"{path.name:<22} {len(record):>5} bytes  {fingerprint}  SNI={sni}")

    manifest_path = OUT / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["quic_clients"] = entries
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved {len(entries)} QUIC ClientHello(s) to the manifest")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
