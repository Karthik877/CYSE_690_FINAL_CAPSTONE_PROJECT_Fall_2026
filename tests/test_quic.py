import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sensor.quic import QUIC_V1, QUIC_V2, QuicSniTracker, client_initial_keys, parse_client_initial
from tests.test_detector import build_client_hello

RFC9001_DCID = bytes.fromhex("8394c8f03e515708")
CONN = ("10.0.0.5", 50000, "1.2.3.4", 443)


def test_initial_keys_match_rfc9001_test_vectors():
    keys = client_initial_keys(RFC9001_DCID, QUIC_V1)

    assert keys.key.hex() == "1f369613dd76d5467730efcbe3b1a22d"
    assert keys.iv.hex() == "fa044b2f42a3fd3b46fb255c"
    assert keys.hp.hex() == "9f50449e04a0e810283a1e9933adedd2"


def test_initial_keys_match_rfc9369_v2_test_vectors():
    keys = client_initial_keys(RFC9001_DCID, QUIC_V2)

    assert keys.key.hex() == "8b1a0bc121284290a29e0971b5cd045d"
    assert keys.iv.hex() == "91f73e2351d8fa91660e909f"
    assert keys.hp.hex() == "45b95e15235d6f45a6b19cbcb0294ba9"


def _varint(value):
    if value < 0x40:
        return bytes([value])
    return struct.pack(">H", 0x4000 | value)


def build_initial(crypto_frames, dcid=RFC9001_DCID, version=QUIC_V1, packet_number=0):
    """Build a protected client Initial packet carrying the given (offset, data) CRYPTO frames."""
    keys = client_initial_keys(dcid, version)
    frames = b"".join(b"\x06" + _varint(off) + _varint(len(d)) + d for off, d in crypto_frames)
    frames += b"\x00" * max(0, 1100 - len(frames))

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
    enc = Cipher(algorithms.AES(keys.hp), modes.ECB()).encryptor()
    mask = enc.update(sample) + enc.finalize()
    packet[0] ^= mask[0] & 0x0F
    for i in range(4):
        packet[pn_offset + i] ^= mask[1 + i]
    return bytes(packet)


def client_hello_message(sni):
    return build_client_hello(sni)[5:]


def test_single_packet_client_hello_yields_sni():
    datagram = build_initial([(0, client_hello_message(b"claude.ai"))])

    assert QuicSniTracker().feed(CONN, datagram) == "claude.ai"


def test_quic_v2_client_hello_yields_sni():
    datagram = build_initial([(0, client_hello_message(b"gemini.google.com"))], version=QUIC_V2)

    assert QuicSniTracker().feed(CONN, datagram) == "gemini.google.com"


def test_client_hello_split_and_reordered_across_packets_is_reassembled():
    hello = client_hello_message(b"grok.com")
    first_half, second_half = hello[:40], hello[40:]
    tracker = QuicSniTracker()

    assert tracker.feed(CONN, build_initial([(40, second_half)], packet_number=1)) is None
    assert tracker.feed(CONN, build_initial([(0, first_half)], packet_number=0)) == "grok.com"
    assert tracker.feed(CONN, build_initial([(0, hello)], packet_number=2)) is None


def test_non_quic_and_tampered_packets_are_ignored():
    datagram = bytearray(build_initial([(0, client_hello_message(b"claude.ai"))]))
    datagram[-1] ^= 0xFF

    assert parse_client_initial(bytes(datagram)) is None
    assert parse_client_initial(b"\x40" + b"\x00" * 50) is None
    assert parse_client_initial(b"") is None
