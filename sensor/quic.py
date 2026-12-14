"""Reads the SNI hostname from QUIC (HTTP/3) Initial packets using the publicly derivable Initial keys."""

from __future__ import annotations

import hashlib
import hmac
import struct
from collections import OrderedDict
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sensor.tls import extract_sni

QUIC_V1 = 0x00000001
QUIC_V2 = 0x6B3343CF

_SALTS = {
    QUIC_V1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
    QUIC_V2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
}
_LABEL_PREFIX = {QUIC_V1: b"quic", QUIC_V2: b"quicv2"}
_INITIAL_TYPE = {QUIC_V1: 0b00, QUIC_V2: 0b01}

_PADDING, _PING, _ACK, _ACK_ECN, _CRYPTO, _CONN_CLOSE = 0x00, 0x01, 0x02, 0x03, 0x06, 0x1C

MAX_PENDING_CONNECTIONS = 1024
MAX_CLIENT_HELLO_BYTES = 16384


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label
    info = struct.pack(">H", length) + bytes([len(full_label)]) + full_label + b"\x00"
    return hmac.new(secret, info + b"\x01", hashlib.sha256).digest()[:length]


@dataclass(frozen=True)
class InitialKeys:
    key: bytes
    iv: bytes
    hp: bytes


def client_initial_keys(dcid: bytes, version: int = QUIC_V1) -> InitialKeys:
    """Derive the client's Initial packet protection keys for a connection."""
    initial_secret = _hkdf_extract(_SALTS[version], dcid)
    client_secret = _hkdf_expand_label(initial_secret, b"client in", 32)
    prefix = _LABEL_PREFIX[version]
    return InitialKeys(
        key=_hkdf_expand_label(client_secret, prefix + b" key", 16),
        iv=_hkdf_expand_label(client_secret, prefix + b" iv", 12),
        hp=_hkdf_expand_label(client_secret, prefix + b" hp", 16),
    )


def _read_varint(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    length = 1 << (first >> 6)
    if pos + length > len(data):
        raise IndexError("truncated varint")
    value = first & 0x3F
    for b in data[pos + 1:pos + length]:
        value = (value << 8) | b
    return value, pos + length


@dataclass
class ParsedInitial:
    version: int
    dcid: bytes
    crypto_frames: list[tuple[int, bytes]]


def parse_client_initial(datagram: bytes) -> ParsedInitial | None:
    """Decrypt the first packet in a UDP datagram if it is a client QUIC Initial, else return None."""
    try:
        if len(datagram) < 7 or not datagram[0] & 0x80:
            return None
        version = struct.unpack(">I", datagram[1:5])[0]
        if version not in _SALTS:
            return None
        if (datagram[0] >> 4) & 0b11 != _INITIAL_TYPE[version]:
            return None

        pos = 5
        dcid_len = datagram[pos]
        if dcid_len > 20:
            return None
        dcid = datagram[pos + 1:pos + 1 + dcid_len]
        pos += 1 + dcid_len
        scid_len = datagram[pos]
        pos += 1 + scid_len
        token_len, pos = _read_varint(datagram, pos)
        pos += token_len
        payload_len, pos = _read_varint(datagram, pos)
        pn_offset = pos
        if pn_offset + payload_len > len(datagram) or payload_len < 20:
            return None

        keys = client_initial_keys(dcid, version)

        sample = datagram[pn_offset + 4:pn_offset + 20]
        encryptor = Cipher(algorithms.AES(keys.hp), modes.ECB()).encryptor()
        mask = encryptor.update(sample) + encryptor.finalize()
        first = datagram[0] ^ (mask[0] & 0x0F)
        pn_len = (first & 0x03) + 1
        pn_bytes = bytes(
            b ^ m for b, m in zip(datagram[pn_offset:pn_offset + pn_len], mask[1:1 + pn_len])
        )
        header = bytes([first]) + datagram[1:pn_offset] + pn_bytes

        packet_number = int.from_bytes(pn_bytes, "big")
        nonce = bytes(a ^ b for a, b in zip(keys.iv, packet_number.to_bytes(12, "big")))
        ciphertext = datagram[pn_offset + pn_len:pn_offset + payload_len]
        plaintext = AESGCM(keys.key).decrypt(nonce, ciphertext, header)
    except (IndexError, struct.error, ValueError, InvalidTag):
        return None

    frames = _crypto_frames(plaintext)
    if frames is None:
        return None
    return ParsedInitial(version=version, dcid=dcid, crypto_frames=frames)


def _crypto_frames(plaintext: bytes) -> list[tuple[int, bytes]] | None:
    frames: list[tuple[int, bytes]] = []
    pos = 0
    try:
        while pos < len(plaintext):
            frame_type = plaintext[pos]
            if frame_type in (_PADDING, _PING):
                pos += 1
            elif frame_type == _CRYPTO:
                offset, pos = _read_varint(plaintext, pos + 1)
                length, pos = _read_varint(plaintext, pos)
                frames.append((offset, plaintext[pos:pos + length]))
                pos += length
            elif frame_type in (_ACK, _ACK_ECN):
                pos += 1
                _, pos = _read_varint(plaintext, pos)
                _, pos = _read_varint(plaintext, pos)
                range_count, pos = _read_varint(plaintext, pos)
                _, pos = _read_varint(plaintext, pos)
                for _ in range(range_count * 2):
                    _, pos = _read_varint(plaintext, pos)
                if frame_type == _ACK_ECN:
                    for _ in range(3):
                        _, pos = _read_varint(plaintext, pos)
            elif frame_type == _CONN_CLOSE:
                break
            else:
                return None
    except IndexError:
        return frames or None
    return frames


@dataclass
class _Reassembly:
    fragments: dict[int, bytes] = field(default_factory=dict)

    def add(self, offset: int, data: bytes) -> None:
        if offset + len(data) <= MAX_CLIENT_HELLO_BYTES:
            self.fragments[offset] = data

    def contiguous(self) -> bytes:
        out = bytearray()
        while True:
            extension = None
            for offset, data in self.fragments.items():
                if offset <= len(out) < offset + len(data):
                    extension = data[len(out) - offset:]
                    break
            if extension is None:
                return bytes(out)
            out += extension


class QuicSniTracker:
    """Reassembles ClientHello messages across QUIC Initial packets and returns them or their SNI."""

    def __init__(self, max_pending: int = MAX_PENDING_CONNECTIONS) -> None:
        self.max_pending = max_pending
        self._pending: OrderedDict[tuple, _Reassembly] = OrderedDict()
        self._done: OrderedDict[tuple, None] = OrderedDict()

    def feed(self, conn_key: tuple, datagram: bytes) -> str | None:
        """Process one UDP payload. Returns the SNI once the ClientHello is complete."""
        record = self.feed_client_hello(conn_key, datagram)
        return extract_sni(record) if record is not None else None

    def feed_client_hello(self, conn_key: tuple, datagram: bytes) -> bytes | None:
        """Process one UDP payload. Returns the ClientHello, as a TLS record, once it is complete."""
        parsed = parse_client_initial(datagram)
        if parsed is None or not parsed.crypto_frames:
            return None

        key = conn_key + (parsed.dcid,)
        if key in self._done:
            return None

        reassembly = self._pending.get(key)
        if reassembly is None:
            reassembly = self._pending[key] = _Reassembly()
            if len(self._pending) > self.max_pending:
                self._pending.popitem(last=False)
        for offset, data in parsed.crypto_frames:
            reassembly.add(offset, data)

        handshake = reassembly.contiguous()
        if len(handshake) < 4 or handshake[0] != 0x01:
            return None
        msg_len = int.from_bytes(handshake[1:4], "big")
        if msg_len + 4 > MAX_CLIENT_HELLO_BYTES:
            self._pending.pop(key, None)
            return None
        if len(handshake) < msg_len + 4:
            return None

        del self._pending[key]
        self._done[key] = None
        if len(self._done) > self.max_pending:
            self._done.popitem(last=False)

        client_hello = handshake[:msg_len + 4]
        return b"\x16\x03\x01" + struct.pack(">H", len(client_hello)) + client_hello
