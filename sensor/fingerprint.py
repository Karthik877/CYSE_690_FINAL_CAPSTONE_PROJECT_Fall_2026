"""TLS ClientHello fingerprinting: JA4 and a browser-or-script classification.

The way a client builds its TLS ClientHello (which ciphers and extensions it
offers, in what order, and which protocols it asks for) depends on the
software, not on the website it connects to. That makes it a way to tell a
web browser from a script or AI agent from a single connection, even when the
connection is reused for many requests and its timing reveals nothing.

ja4() follows the JA4 TLS client fingerprint specification (FoxIO, BSD 3-Clause):

    t13d1517h2_8daaf6152771_cb7bf5808d99
    a          b            c

    a  transport (t = TCP, q = QUIC), highest TLS version, d if an SNI was sent
       or i if not, cipher count, extension count, and the first and last
       character of the first ALPN value (00 if none)
    b  first 12 hex digits of the SHA-256 of the sorted cipher list
    c  first 12 hex digits of the SHA-256 of the sorted extension list, minus
       SNI and ALPN, then an underscore and the signature algorithms in order

GREASE values (RFC 8701) are left out everywhere, so a browser's fingerprint
stays the same from one connection to the next.

classify() uses traits rather than a list of known fingerprints, so it keeps
working when browsers update. It was tuned on the real ClientHellos in
tests/fixtures/client_hellos/: browsers (Chrome, Edge, Firefox) offer an ECH
extension and HTTP/2 and send many extensions; scripts (Python ssl, requests,
httpx, the Anthropic and OpenAI SDKs, curl) do none of that. Anything in
between is "unknown" rather than forced into one group. QUIC handshakes have
their own rule, checked against Firefox's real QUIC hellos in the same folder
(see classify()). A client built to
imitate a browser's handshake will be classified as a browser.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

BROWSER = "browser"
SCRIPT = "script"
UNKNOWN = "unknown"

EXT_SERVER_NAME = 0x0000
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_ALPN = 0x0010
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_ECH = 0xFE0D

BROWSER_MIN_EXTENSIONS = 15
SCRIPT_MAX_EXTENSIONS = 14

TLS_VERSIONS = {
    0x0304: "13",
    0x0303: "12",
    0x0302: "11",
    0x0301: "10",
    0x0300: "s3",
    0x0002: "s2",
    0xFEFF: "d1",
    0xFEFD: "d2",
    0xFEFC: "d3",
}


def is_grease(value: int) -> bool:
    """True for the reserved GREASE values 0x0a0a, 0x1a1a, ..., 0xfafa (RFC 8701)."""
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


@dataclass(frozen=True)
class ClientHello:
    legacy_version: int
    ciphers: tuple[int, ...]
    extensions: tuple[int, ...]
    signature_algorithms: tuple[int, ...]
    alpn: tuple[bytes, ...]
    supported_versions: tuple[int, ...]
    sni: str | None

    @property
    def has_grease(self) -> bool:
        return any(is_grease(v) for v in (*self.ciphers, *self.extensions, *self.supported_versions))

    @property
    def extension_count(self) -> int:
        return sum(1 for e in self.extensions if not is_grease(e))


@dataclass(frozen=True)
class Fingerprint:
    ja4: str
    client_type: str


def _handshake_bytes(data: bytes) -> bytes:
    """The handshake message, from either TLS records or a bare message (as QUIC carries it)."""
    if data[:1] == b"\x01":
        return data
    message = b""
    pos = 0
    while pos + 5 <= len(data) and data[pos] == 0x16:
        length = struct.unpack(">H", data[pos + 3:pos + 5])[0]
        message += data[pos + 5:pos + 5 + length]
        pos += 5 + length
    return message


def _u16_list(data: bytes) -> tuple[int, ...]:
    if len(data) % 2:
        raise ValueError("odd length")
    return tuple(struct.unpack(f">{len(data) // 2}H", data)) if data else ()


def parse_client_hello(data: bytes) -> ClientHello | None:
    """Parse a TLS ClientHello, as TLS records or a bare handshake message. None if it isn't one."""
    try:
        msg = _handshake_bytes(data)
        if len(msg) < 4 or msg[0] != 0x01:
            return None
        end = 4 + int.from_bytes(msg[1:4], "big")
        if end > len(msg):
            return None

        legacy_version = struct.unpack(">H", msg[4:6])[0]
        pos = 6 + 32
        pos += 1 + msg[pos]
        cipher_len = struct.unpack(">H", msg[pos:pos + 2])[0]
        ciphers = _u16_list(msg[pos + 2:pos + 2 + cipher_len])
        pos += 2 + cipher_len
        pos += 1 + msg[pos]
        if pos > end:
            return None

        extensions: list[int] = []
        signature_algorithms: tuple[int, ...] = ()
        alpn: list[bytes] = []
        supported_versions: tuple[int, ...] = ()
        sni = None
        if pos + 2 <= end:
            ext_end = pos + 2 + struct.unpack(">H", msg[pos:pos + 2])[0]
            if ext_end > end:
                return None
            pos += 2
            while pos + 4 <= ext_end:
                ext_type, ext_len = struct.unpack(">HH", msg[pos:pos + 4])
                body = msg[pos + 4:pos + 4 + ext_len]
                if len(body) != ext_len:
                    return None
                extensions.append(ext_type)
                if ext_type == EXT_SERVER_NAME and len(body) >= 5 and body[2] == 0:
                    name_len = struct.unpack(">H", body[3:5])[0]
                    sni = body[5:5 + name_len].decode("ascii", errors="ignore")
                elif ext_type == EXT_SIGNATURE_ALGORITHMS and len(body) >= 2:
                    signature_algorithms = _u16_list(body[2:2 + struct.unpack(">H", body[:2])[0]])
                elif ext_type == EXT_ALPN and len(body) >= 2:
                    i = 2
                    while i < len(body):
                        alpn.append(body[i + 1:i + 1 + body[i]])
                        i += 1 + body[i]
                elif ext_type == EXT_SUPPORTED_VERSIONS and len(body) >= 1:
                    supported_versions = _u16_list(body[1:1 + body[0]])
                pos += 4 + ext_len
    except (IndexError, struct.error, ValueError):
        return None

    return ClientHello(
        legacy_version=legacy_version,
        ciphers=ciphers,
        extensions=tuple(extensions),
        signature_algorithms=signature_algorithms,
        alpn=tuple(alpn),
        supported_versions=supported_versions,
        sni=sni,
    )


def _version_code(hello: ClientHello) -> str:
    versions = [v for v in hello.supported_versions if not is_grease(v)]
    version = max(versions) if versions else hello.legacy_version
    return TLS_VERSIONS.get(version, "00")


def _alpn_code(alpn: tuple[bytes, ...]) -> str:
    if not alpn or not alpn[0]:
        return "00"
    first, last = alpn[0][0], alpn[0][-1]
    if bytes([first]).isalnum() and bytes([last]).isalnum() and first < 0x80 and last < 0x80:
        return chr(first) + chr(last)
    hexed = alpn[0].hex()
    return hexed[0] + hexed[-1]


def _count(n: int) -> str:
    return f"{min(n, 99):02d}"


def _hash12(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:12] if text else "000000000000"


def ja4(hello: ClientHello, transport: str = "t") -> str:
    """The JA4 fingerprint of a ClientHello. transport is "t" for TLS over TCP or "q" for QUIC."""
    ciphers = [c for c in hello.ciphers if not is_grease(c)]
    extensions = [e for e in hello.extensions if not is_grease(e)]
    part_a = (
        transport
        + _version_code(hello)
        + ("d" if EXT_SERVER_NAME in extensions else "i")
        + _count(len(ciphers))
        + _count(len(extensions))
        + _alpn_code(hello.alpn)
    )
    part_b = _hash12(",".join(f"{c:04x}" for c in sorted(ciphers)))
    hashed_extensions = ",".join(f"{e:04x}" for e in sorted(e for e in extensions if e not in (EXT_SERVER_NAME, EXT_ALPN)))
    signatures = ",".join(f"{s:04x}" for s in hello.signature_algorithms if not is_grease(s))
    part_c = _hash12(f"{hashed_extensions}_{signatures}" if signatures else hashed_extensions)
    return f"{part_a}_{part_b}_{part_c}"


def classify(hello: ClientHello, transport: str = "t") -> str:
    """browser, script, or unknown, from traits of the ClientHello.

    QUIC gets its own rule because browsers send a different ClientHello over
    QUIC: only h3, fewer ciphers and extensions, and no TCP-only extensions
    (Firefox's real QUIC hellos have 3 ciphers and 14 to 16 extensions). Over
    QUIC an ECH extension and h3 mean a browser. No QUIC hello is called a
    script, since no script we tested uses QUIC.
    """
    has_ech = EXT_ECH in hello.extensions
    if transport == "q":
        return BROWSER if has_ech and b"h3" in hello.alpn else UNKNOWN
    offers_h2 = b"h2" in hello.alpn
    count = hello.extension_count
    if has_ech and offers_h2 and count >= BROWSER_MIN_EXTENSIONS:
        return BROWSER
    if not has_ech and not hello.has_grease and count <= SCRIPT_MAX_EXTENSIONS:
        return SCRIPT
    return UNKNOWN


def fingerprint(data: bytes, transport: str = "t") -> Fingerprint | None:
    """JA4 and client type for a ClientHello, or None if data isn't a ClientHello."""
    hello = parse_client_hello(data)
    if hello is None:
        return None
    return Fingerprint(ja4=ja4(hello, transport), client_type=classify(hello, transport))
