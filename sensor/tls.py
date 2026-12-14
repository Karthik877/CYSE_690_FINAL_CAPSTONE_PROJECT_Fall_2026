"""Parses a TLS ClientHello to read the SNI hostname, which is sent in plaintext."""

from __future__ import annotations

import struct


def extract_sni(tls_payload: bytes) -> str | None:
    """Parse a TLS ClientHello record and return its SNI hostname, if present."""
    try:
        if len(tls_payload) < 6 or tls_payload[0] != 0x16:
            return None

        pos = 5  # skip TLS record header (type, version, length)
        if tls_payload[pos] != 0x01:  # handshake type: ClientHello
            return None

        pos += 4  # skip handshake header (type, length)
        pos += 2 + 32  # skip client version and random

        session_id_len = tls_payload[pos]
        pos += 1 + session_id_len

        cipher_suites_len = struct.unpack(">H", tls_payload[pos:pos + 2])[0]
        pos += 2 + cipher_suites_len

        compression_len = tls_payload[pos]
        pos += 1 + compression_len

        if pos + 2 > len(tls_payload):
            return None
        extensions_len = struct.unpack(">H", tls_payload[pos:pos + 2])[0]
        pos += 2
        extensions_end = pos + extensions_len

        while pos + 4 <= extensions_end:
            ext_type = struct.unpack(">H", tls_payload[pos:pos + 2])[0]
            ext_len = struct.unpack(">H", tls_payload[pos + 2:pos + 4])[0]
            ext_data_start = pos + 4

            if ext_type == 0x0000:  # server_name
                sni_list_len = struct.unpack(">H", tls_payload[ext_data_start:ext_data_start + 2])[0]
                entry_pos = ext_data_start + 2
                entry_end = entry_pos + sni_list_len
                while entry_pos + 3 <= entry_end:
                    name_type = tls_payload[entry_pos]
                    name_len = struct.unpack(">H", tls_payload[entry_pos + 1:entry_pos + 3])[0]
                    name_start = entry_pos + 3
                    if name_type == 0:  # host_name
                        return tls_payload[name_start:name_start + name_len].decode("ascii", errors="ignore")
                    entry_pos = name_start + name_len
                return None

            pos = ext_data_start + ext_len

        return None
    except (IndexError, struct.error):
        return None
