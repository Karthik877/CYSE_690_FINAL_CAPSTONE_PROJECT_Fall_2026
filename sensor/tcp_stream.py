"""Reassembles TLS ClientHellos that span more than one TCP segment.

A TCP segment carries at most about 1,448 bytes on a typical network, and
current browsers send ClientHellos of about 2 KB (post-quantum key shares make
them larger), so the handshake arrives in two segments. Chrome and Edge also
shuffle their extension order on every connection, which puts the SNI in the
second segment about half the time. Reading each segment on its own then
misses the hostname, and the fingerprint, for those connections.

TcpHelloTracker collects a connection's first data segments until the whole
ClientHello has arrived, then returns it once. A connection's starting point is
taken from its SYN, or from the first segment that begins a TLS handshake
record when the SYN wasn't captured. Segments may arrive out of order or be
retransmitted. Memory is bounded the same way as QUIC reassembly in
sensor/quic.py.
"""

from __future__ import annotations

import struct
from collections import OrderedDict
from dataclasses import dataclass, field

MAX_PENDING_CONNECTIONS = 1024
MAX_CLIENT_HELLO_BYTES = 16384
SEQ_SPACE = 2**32


def complete_client_hello(data: bytes) -> bytes | None:
    """The TLS records holding one complete ClientHello at the start of data, or None if more is needed."""
    pos = 0
    handshake = b""
    while pos + 5 <= len(data):
        if data[pos] != 0x16:
            return None
        length = struct.unpack(">H", data[pos + 3:pos + 5])[0]
        if pos + 5 + length > len(data):
            return None
        handshake += data[pos + 5:pos + 5 + length]
        pos += 5 + length
        if len(handshake) >= 4:
            if handshake[0] != 0x01:
                return None
            if len(handshake) >= 4 + int.from_bytes(handshake[1:4], "big"):
                return data[:pos]
    return None


def _starts_client_hello(payload: bytes) -> bool:
    return len(payload) >= 6 and payload[0] == 0x16 and payload[1] == 0x03 and payload[5] == 0x01


@dataclass
class _Stream:
    start_seq: int
    segments: dict[int, bytes] = field(default_factory=dict)

    def add(self, seq: int, payload: bytes) -> None:
        offset = (seq - self.start_seq) % SEQ_SPACE
        if offset < MAX_CLIENT_HELLO_BYTES:
            self.segments[offset] = payload[:MAX_CLIENT_HELLO_BYTES - offset]

    def contiguous(self) -> bytes:
        out = bytearray()
        while True:
            extension = None
            for offset, data in self.segments.items():
                if offset <= len(out) < offset + len(data):
                    extension = data[len(out) - offset:]
                    break
            if extension is None:
                return bytes(out)
            out += extension


class TcpHelloTracker:
    """Returns each TCP connection's ClientHello once it has fully arrived, however it was segmented."""

    def __init__(self, max_pending: int = MAX_PENDING_CONNECTIONS) -> None:
        self.max_pending = max_pending
        self._pending: OrderedDict[tuple, _Stream] = OrderedDict()
        self._done: OrderedDict[tuple, None] = OrderedDict()

    def _remember(self, table: OrderedDict, key: tuple, value) -> None:
        table[key] = value
        if len(table) > self.max_pending:
            table.popitem(last=False)

    def feed(self, conn_key: tuple, seq: int, payload: bytes, syn: bool = False) -> bytes | None:
        """Process one client-to-server TCP segment. Returns the ClientHello records once complete.

        Data in a SYN (TCP Fast Open) starts one past the SYN's sequence number, as TCP defines.
        """
        if syn:
            self._done.pop(conn_key, None)
            seq = (seq + 1) % SEQ_SPACE
            self._remember(self._pending, conn_key, _Stream(start_seq=seq))
        if not payload or conn_key in self._done:
            return None

        stream = self._pending.get(conn_key)
        if stream is None:
            if not _starts_client_hello(payload):
                return None
            hello = complete_client_hello(payload)
            if hello is not None:
                self._remember(self._done, conn_key, None)
                return hello
            stream = _Stream(start_seq=seq)
            self._remember(self._pending, conn_key, stream)

        stream.add(seq, payload)
        data = stream.contiguous()
        if len(data) >= 6 and not _starts_client_hello(data):
            del self._pending[conn_key]
            self._remember(self._done, conn_key, None)
            return None
        hello = complete_client_hello(data)
        if hello is None:
            return None
        del self._pending[conn_key]
        self._remember(self._done, conn_key, None)
        return hello
