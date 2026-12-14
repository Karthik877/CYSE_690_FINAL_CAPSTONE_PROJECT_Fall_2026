"""Collect real TLS ClientHellos from local clients, for TLS fingerprinting tests.

A listener on 127.0.0.1:443 reads the first TLS handshake message each client
sends, saves it here, and closes the connection, so the clients see a failed
connection. Clients are pointed at it with hostname overrides, so their real
handshake, with the real SNI, arrives here. Nothing is sent to the internet:
Chrome and Edge resolve every other hostname to nothing, Firefox sends
everything else to a closed proxy port, and the Python clients only resolve the
overridden hostnames.

Run from the repository root:

    python tests/fixtures/client_hellos/collect.py
    python tests/fixtures/client_hellos/collect.py --only firefox,openai-sdk

Clients that aren't installed are skipped. --only collects just the named
clients and keeps the other manifest entries, so adding a client doesn't
rewrite files that haven't changed (each handshake carries fresh random bytes,
so recollecting changes every file even when its fingerprint doesn't). With
tshark installed, the manifest also records Wireshark's JA4 for each file.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

OUT = Path(__file__).resolve().parent
HOST, PORT = "127.0.0.1", 443
OVERRIDDEN = ("api.openai.com", "api.anthropic.com", "chatgpt.com")

BROWSER_PATHS = {
    "chrome": [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/usr/bin/google-chrome",
    ],
    "edge": [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/usr/bin/microsoft-edge",
    ],
    "firefox": [
        r"C:\Program Files\Mozilla Firefox\firefox.exe",
        r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe",
        "/Applications/Firefox.app/Contents/MacOS/firefox",
        "/usr/bin/firefox",
    ],
}

FIREFOX_PREFS = {
    "network.dns.localDomains": "chatgpt.com",
    "network.trr.mode": 5,
    "network.proxy.type": 1,
    "network.proxy.http": "127.0.0.1",
    "network.proxy.http_port": 9,
    "network.proxy.ssl": "127.0.0.1",
    "network.proxy.ssl_port": 9,
    "network.proxy.no_proxies_on": "chatgpt.com",
    "network.captive-portal-service.enabled": False,
    "network.connectivity-service.enabled": False,
    "browser.safebrowsing.malware.enabled": False,
    "browser.safebrowsing.phishing.enabled": False,
    "browser.shell.checkDefaultBrowser": False,
    "app.update.enabled": False,
    "extensions.update.enabled": False,
    "datareporting.healthreport.uploadEnabled": False,
    "datareporting.policy.dataSubmissionEnabled": False,
    "toolkit.telemetry.enabled": False,
}

MODULES = {
    "python-requests": "requests",
    "python-httpx": "httpx",
    "anthropic-sdk": "anthropic",
    "openai-sdk": "openai",
}

received: list[bytes] = []
lock = threading.Lock()
_real_getaddrinfo = socket.getaddrinfo


def _read_exact(conn: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise ConnectionError("closed early")
        data += chunk
    return data


def read_client_hello(conn: socket.socket) -> bytes:
    """Read TLS records until one complete ClientHello handshake message has arrived."""
    records = b""
    handshake = b""
    while True:
        header = _read_exact(conn, 5)
        if header[0] != 0x16:
            raise ValueError(f"not a handshake record: {header[0]:#x}")
        body = _read_exact(conn, struct.unpack(">H", header[3:5])[0])
        records += header + body
        handshake += body
        if len(handshake) >= 4 and len(handshake) >= int.from_bytes(handshake[1:4], "big") + 4:
            return records


def _serve(listener: socket.socket) -> None:
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        conn.settimeout(5)
        try:
            hello = read_client_hello(conn)
            with lock:
                received.append(hello)
        except (OSError, ValueError, ConnectionError):
            pass
        finally:
            conn.close()


def _local_dns(host, port, *args, **kwargs):
    if host in OVERRIDDEN:
        return _real_getaddrinfo(HOST, port, *args, **kwargs)
    raise socket.gaierror("blocked during fingerprint collection")


def _with_local_dns(fn):
    def run():
        socket.getaddrinfo = _local_dns
        try:
            fn()
        finally:
            socket.getaddrinfo = _real_getaddrinfo
    return run


def _python_ssl() -> None:
    import ssl
    with socket.create_connection((HOST, PORT), timeout=5) as raw:
        with ssl.create_default_context().wrap_socket(raw, server_hostname="api.openai.com"):
            pass


def _requests() -> None:
    import requests
    requests.get("https://api.openai.com/v1/models", timeout=5)


def _httpx() -> None:
    import httpx
    httpx.get("https://api.openai.com/v1/models", timeout=5)


def _anthropic_sdk() -> None:
    import anthropic
    client = anthropic.Anthropic(api_key="sk-ant-local-fingerprint-test", max_retries=0, timeout=5)
    client.messages.create(model="claude-sonnet-5", max_tokens=1, messages=[{"role": "user", "content": "x"}])


def _openai_sdk() -> None:
    import openai
    client = openai.OpenAI(api_key="sk-local-fingerprint-test", max_retries=0, timeout=5)
    client.models.list()


def _curl() -> None:
    subprocess.run(
        ["curl", "-s", "-o", os.devnull, "--max-time", "5", "--resolve", "api.openai.com:443:127.0.0.1",
         "https://api.openai.com/v1/models"],
        capture_output=True,
    )


def _find_browser(name: str) -> str | None:
    return next((p for p in BROWSER_PATHS[name] if Path(p).is_file()), None)


def _chromium(name: str):
    def run() -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
            proc = subprocess.Popen([
                _find_browser(name), "--headless=new", "--disable-gpu", "--no-first-run",
                "--no-default-browser-check", "--disable-background-networking", "--disable-component-update",
                "--disable-sync", f"--user-data-dir={profile}",
                "--host-resolver-rules=MAP chatgpt.com 127.0.0.1, MAP * ~NOTFOUND",
                "https://chatgpt.com/",
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(6)
            proc.terminate()
            proc.wait(timeout=10)
    return run


def _firefox() -> None:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        prefs = "".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in FIREFOX_PREFS.items())
        Path(profile, "user.js").write_text(prefs, encoding="utf-8")
        proc = subprocess.Popen(
            [_find_browser("firefox"), "--headless", "--no-remote", "--profile", profile, "https://chatgpt.com/"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        time.sleep(8)
        proc.terminate()
        proc.wait(timeout=10)


JOBS = [
    ("chrome", _chromium("chrome"), "chatgpt.com", "browser"),
    ("edge", _chromium("edge"), "chatgpt.com", "browser"),
    ("firefox", _firefox, "chatgpt.com", "browser"),
    ("python-ssl", _python_ssl, "api.openai.com", "script"),
    ("python-requests", _with_local_dns(_requests), "api.openai.com", "script"),
    ("python-httpx", _with_local_dns(_httpx), "api.openai.com", "script"),
    ("anthropic-sdk", _with_local_dns(_anthropic_sdk), "api.anthropic.com", "script"),
    ("openai-sdk", _with_local_dns(_openai_sdk), "api.openai.com", "script"),
    ("curl", _curl, "api.openai.com", "script"),
]


def _has_module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def _available(name: str) -> bool:
    if name in BROWSER_PATHS:
        return _find_browser(name) is not None
    if name == "curl":
        return shutil.which("curl") is not None
    return name not in MODULES or _has_module(MODULES[name])


def _module_version(name: str) -> str:
    return getattr(__import__(name), "__version__", "") if _has_module(name) else ""


def _browser_version(path: str) -> str:
    if os.name == "nt":
        cmd = f"(Get-Item '{path}').VersionInfo.ProductVersion"
        out = subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True).stdout
    else:
        out = subprocess.run([path, "--version"], capture_output=True, text=True).stdout
    return out.strip().splitlines()[-1] if out.strip() else ""


def _version(name: str) -> str:
    import ssl
    python = f"Python {sys.version.split()[0]}, {ssl.OPENSSL_VERSION}"
    httpx = _module_version("httpx")
    if name in BROWSER_PATHS:
        return f"{name.capitalize()} {_browser_version(_find_browser(name))}".strip()
    if name == "curl":
        lines = subprocess.run(["curl", "--version"], capture_output=True, text=True).stdout.splitlines()
        return lines[0] if lines else "curl"
    return {
        "python-ssl": python,
        "python-requests": f"requests {_module_version('requests')} on {python}",
        "python-httpx": f"httpx {httpx} on {python}",
        "anthropic-sdk": f"anthropic {_module_version('anthropic')} (httpx {httpx}) on {python}",
        "openai-sdk": f"openai {_module_version('openai')} (httpx {httpx}) on {python}",
    }.get(name, "")


def _collect(run, sni: str, wait: float) -> bytes | None:
    from sensor.tls import extract_sni

    with lock:
        received.clear()
    try:
        run()
    except Exception:
        pass
    deadline = time.time() + wait
    while time.time() < deadline:
        with lock:
            if received:
                break
        time.sleep(0.1)
    time.sleep(0.5)
    with lock:
        return next((h for h in received if extract_sni(h) == sni), None)


def _tshark_ja4(files: list[Path]) -> dict[str, str]:
    try:
        from sensor.tshark_check import find_tshark
        tshark = find_tshark()
    except Exception:
        return {}
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw
    from scapy.utils import wrpcap

    packets = []
    for i, path in enumerate(files):
        pkt = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src=f"10.0.0.{10 + i}", dst="203.0.113.5")
            / TCP(sport=50000 + i, dport=443, flags="PA", seq=1000)
            / Raw(path.read_bytes())
        )
        pkt.time = 1_800_000_000 + i
        packets.append(pkt)
    with tempfile.TemporaryDirectory() as tmp:
        pcap = Path(tmp) / "hellos.pcap"
        wrpcap(str(pcap), packets)
        out = subprocess.run(
            [tshark, "-r", str(pcap), "-n", "-d", "tcp.port==443,tls", "-T", "fields", "-E", "separator=|",
             "-e", "ip.src", "-e", "tls.handshake.ja4"],
            capture_output=True, text=True,
        ).stdout
    by_ip = dict(line.split("|", 1) for line in out.splitlines() if "|" in line)
    return {path.name: by_ip.get(f"10.0.0.{10 + i}", "") for i, path in enumerate(files)}


def main(argv: list[str] | None = None) -> int:
    names = [name for name, *_ in JOBS]
    parser = argparse.ArgumentParser(description="Collect real TLS ClientHellos from local clients")
    parser.add_argument("--only", help=f"Comma-separated clients to collect ({', '.join(names)}), keeping the rest")
    args = parser.parse_args(argv)
    wanted = [n.strip() for n in args.only.split(",")] if args.only else names
    unknown = [n for n in wanted if n not in names]
    if unknown:
        parser.error(f"unknown client(s): {', '.join(unknown)}; choose from {', '.join(names)}")

    manifest_path = OUT / "manifest.json"
    previous = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    kept = {e["client"]: e for e in previous.get("clients", []) if args.only and e["client"] not in wanted}

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind((HOST, PORT))
    listener.listen(32)
    threading.Thread(target=_serve, args=(listener,), daemon=True).start()

    collected: dict[str, dict] = {}
    for name, run, sni, client_type in JOBS:
        if name not in wanted:
            continue
        if not _available(name):
            print(f"{name:<16} skipped: not installed")
            continue
        hello = _collect(run, sni, wait=10.0 if client_type == "browser" else 3.0)
        if hello is None:
            print(f"{name:<16} no ClientHello received")
            continue
        path = OUT / f"{name}.bin"
        path.write_bytes(hello)
        collected[name] = {
            "file": path.name,
            "client": name,
            "client_type": client_type,
            "version": _version(name),
            "sni": sni,
            "bytes": len(hello),
        }
        print(f"{name:<16} {len(hello):>5} bytes  SNI={sni}")
    listener.close()

    ja4 = _tshark_ja4([OUT / e["file"] for e in collected.values()])
    for entry in collected.values():
        entry["ja4_wireshark"] = ja4.get(entry["file"], "")

    entries = [collected.get(n) or kept[n] for n in names if n in collected or n in kept]
    manifest = {
        "collected": previous.get("collected", date.today().isoformat()) if args.only else date.today().isoformat(),
        "platform": "Windows 11" if os.name == "nt" else sys.platform,
        "clients": entries,
    }
    if "quic_clients" in previous:
        manifest["quic_clients"] = previous["quic_clients"]
    if args.only and not collected:
        print("\nNothing collected; manifest left unchanged")
        return 0
    if args.only:
        manifest["updated"] = date.today().isoformat()
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"\nCollected {len(collected)} ClientHello(s); manifest lists {len(entries)} client(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
