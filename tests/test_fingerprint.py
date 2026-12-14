import json
import struct
from pathlib import Path

import pytest

from sensor.fingerprint import (
    BROWSER,
    EXT_ALPN,
    EXT_ECH,
    EXT_SERVER_NAME,
    EXT_SIGNATURE_ALGORITHMS,
    EXT_SUPPORTED_VERSIONS,
    SCRIPT,
    UNKNOWN,
    classify,
    fingerprint,
    is_grease,
    ja4,
    parse_client_hello,
)

FIXTURES = Path(__file__).parent / "fixtures" / "client_hellos"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
CLIENTS = MANIFEST["clients"]
QUIC_CLIENTS = MANIFEST["quic_clients"]


def real(name):
    return (FIXTURES / f"{name}.bin").read_bytes()


def sni_ext(name):
    entry = b"\x00" + struct.pack(">H", len(name)) + name
    return EXT_SERVER_NAME, struct.pack(">H", len(entry)) + entry


def alpn_ext(*protocols):
    items = b"".join(bytes([len(p)]) + p for p in protocols)
    return EXT_ALPN, struct.pack(">H", len(items)) + items


def sigalg_ext(*algs):
    return EXT_SIGNATURE_ALGORITHMS, struct.pack(">H", 2 * len(algs)) + b"".join(struct.pack(">H", a) for a in algs)


def versions_ext(*versions):
    return EXT_SUPPORTED_VERSIONS, bytes([2 * len(versions)]) + b"".join(struct.pack(">H", v) for v in versions)


def build_hello(ciphers=(0x1301,), extensions=(), legacy_version=0x0303, record=True):
    exts = b"".join(struct.pack(">HH", t, len(body)) + body for t, body in extensions)
    body = (
        struct.pack(">H", legacy_version)
        + b"\x00" * 32
        + b"\x00"
        + struct.pack(">H", 2 * len(ciphers)) + b"".join(struct.pack(">H", c) for c in ciphers)
        + b"\x01\x00"
        + (struct.pack(">H", len(exts)) + exts if extensions else b"")
    )
    message = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(message)) + message if record else message


@pytest.mark.parametrize("client", CLIENTS, ids=[c["client"] for c in CLIENTS])
def test_ja4_matches_wireshark_for_real_clients(client):
    assert client["ja4_wireshark"], "manifest is missing Wireshark's JA4; rerun collect.py with tshark installed"
    assert ja4(parse_client_hello(real(client["client"]))) == client["ja4_wireshark"]


@pytest.mark.parametrize("client", CLIENTS, ids=[c["client"] for c in CLIENTS])
def test_real_clients_are_classified_correctly(client):
    assert fingerprint(real(client["client"])).client_type == client["client_type"]


@pytest.mark.parametrize("client", CLIENTS, ids=[c["client"] for c in CLIENTS])
def test_parser_reads_the_real_sni(client):
    assert parse_client_hello(real(client["client"])).sni == client["sni"]


@pytest.mark.parametrize("client", QUIC_CLIENTS, ids=[c["client"] for c in QUIC_CLIENTS])
def test_ja4_matches_wireshark_for_real_quic_hellos(client):
    assert client["ja4_wireshark"], "manifest is missing Wireshark's JA4; rerun extract_quic.py with tshark installed"
    assert ja4(parse_client_hello(real(client["client"])), "q") == client["ja4_wireshark"]


@pytest.mark.parametrize("client", QUIC_CLIENTS, ids=[c["client"] for c in QUIC_CLIENTS])
def test_real_quic_browser_hellos_are_classified_as_browsers(client):
    assert fingerprint(real(client["client"]), "q").client_type == BROWSER
    assert parse_client_hello(real(client["client"])).sni == client["sni"]


@pytest.mark.parametrize("client", QUIC_CLIENTS, ids=[c["client"] for c in QUIC_CLIENTS])
def test_real_quic_hellos_fail_the_tcp_rule(client):
    hello = parse_client_hello(real(client["client"]))
    assert hello.alpn == (b"h3",)
    assert classify(hello, "t") == UNKNOWN


def test_firefox_sends_a_different_hello_over_quic_than_over_tcp():
    tcp = ja4(parse_client_hello(real("firefox")), "q")
    quic = {ja4(parse_client_hello(real(c["client"])), "q") for c in QUIC_CLIENTS}
    assert tcp not in quic
    assert all(not parse_client_hello(real(c["client"])).has_grease for c in QUIC_CLIENTS)


def test_quic_rule_needs_ech_and_h3():
    filler = [(0x0100 + i, b"") for i in range(10)]
    assert classify(parse_client_hello(build_hello(extensions=[(EXT_ECH, b"\x00"), alpn_ext(b"h3")] + filler)), "q") == BROWSER
    assert classify(parse_client_hello(build_hello(extensions=[alpn_ext(b"h3")] + filler)), "q") == UNKNOWN
    assert classify(parse_client_hello(build_hello(extensions=[(EXT_ECH, b"\x00"), alpn_ext(b"h2")] + filler)), "q") == UNKNOWN


def test_quic_hellos_are_never_classified_as_scripts():
    script_like = build_hello(extensions=[sni_ext(b"api.openai.com"), alpn_ext(b"h3")])
    assert classify(parse_client_hello(script_like), "t") == SCRIPT
    assert classify(parse_client_hello(script_like), "q") == UNKNOWN


def test_tcp_rule_is_unchanged_by_the_quic_rule():
    for client in CLIENTS:
        hello = parse_client_hello(real(client["client"]))
        assert classify(hello) == classify(hello, "t") == client["client_type"]


def test_fixtures_cover_both_client_types():
    types = {c["client_type"] for c in CLIENTS}
    assert types == {BROWSER, SCRIPT}
    assert {"chrome", "edge", "firefox"} <= {c["client"] for c in CLIENTS}


def test_chrome_and_edge_send_grease_but_firefox_does_not():
    assert parse_client_hello(real("chrome")).has_grease
    assert parse_client_hello(real("edge")).has_grease
    assert not parse_client_hello(real("firefox")).has_grease


def test_browsers_share_a_cipher_list_and_sdks_match_httpx():
    browser_b = {ja4(parse_client_hello(real(n))).split("_")[1] for n in ("chrome", "edge", "firefox")}
    sdk_ja4 = {ja4(parse_client_hello(real(n))) for n in ("python-httpx", "anthropic-sdk", "openai-sdk")}
    assert len(browser_b) == 1
    assert len(sdk_ja4) == 1


def test_bare_handshake_message_gives_the_same_ja4_as_a_tls_record():
    record = real("chrome")
    bare = record[5:]
    assert ja4(parse_client_hello(bare)) == ja4(parse_client_hello(record))


def test_quic_transport_changes_only_the_first_letter():
    hello = parse_client_hello(real("firefox"))
    tcp, quic = ja4(hello, "t"), ja4(hello, "q")
    assert quic.startswith("q")
    assert quic[1:] == tcp[1:]


def test_client_hello_split_across_two_tls_records_is_reassembled():
    message = build_hello(extensions=[sni_ext(b"claude.ai"), alpn_ext(b"h2")], record=False)
    half = len(message) // 2
    split = (
        b"\x16\x03\x01" + struct.pack(">H", half) + message[:half]
        + b"\x16\x03\x01" + struct.pack(">H", len(message) - half) + message[half:]
    )
    assert parse_client_hello(split).sni == "claude.ai"


def test_version_comes_from_supported_versions_ignoring_grease():
    hello = parse_client_hello(build_hello(extensions=[versions_ext(0x7A7A, 0x0304, 0x0303)]))
    assert ja4(hello).startswith("t13")


def test_version_falls_back_to_legacy_version_without_supported_versions():
    assert ja4(parse_client_hello(build_hello(legacy_version=0x0303))).startswith("t12")
    assert ja4(parse_client_hello(build_hello(legacy_version=0x0301))).startswith("t10")


def test_missing_sni_is_marked_i_and_present_sni_d():
    assert ja4(parse_client_hello(build_hello()))[3] == "i"
    assert ja4(parse_client_hello(build_hello(extensions=[sni_ext(b"grok.com")])))[3] == "d"


def test_grease_is_excluded_from_counts_and_hashes():
    plain = build_hello(ciphers=(0x1301, 0x1302), extensions=[sni_ext(b"claude.ai"), alpn_ext(b"h2")])
    greased = build_hello(
        ciphers=(0x2A2A, 0x1301, 0x1302),
        extensions=[(0x3A3A, b""), sni_ext(b"claude.ai"), alpn_ext(b"h2"), (0xBABA, b"\x00")],
    )
    assert ja4(parse_client_hello(greased)) == ja4(parse_client_hello(plain))
    assert ja4(parse_client_hello(plain))[4:8] == "0202"


def test_cipher_and_extension_order_does_not_change_ja4():
    forward = build_hello(ciphers=(0x1301, 0x1302, 0x1303), extensions=[sni_ext(b"x.ai"), (0x0017, b""), (0x002D, b"\x01\x01")])
    shuffled = build_hello(ciphers=(0x1303, 0x1301, 0x1302), extensions=[(0x002D, b"\x01\x01"), (0x0017, b""), sni_ext(b"x.ai")])
    assert ja4(parse_client_hello(forward)) == ja4(parse_client_hello(shuffled))


def test_signature_algorithm_order_does_change_ja4():
    one = build_hello(extensions=[sigalg_ext(0x0403, 0x0804)])
    other = build_hello(extensions=[sigalg_ext(0x0804, 0x0403)])
    assert ja4(parse_client_hello(one)) != ja4(parse_client_hello(other))


def test_counts_are_capped_at_99():
    many = build_hello(ciphers=tuple(range(0x0100, 0x0100 + 120)))
    assert ja4(parse_client_hello(many))[4:6] == "99"


def test_no_ciphers_or_extensions_hash_to_zeros():
    empty = parse_client_hello(build_hello(ciphers=()))
    assert ja4(empty).endswith("_000000000000_000000000000")


@pytest.mark.parametrize("protocols, code", [
    ((b"h2", b"http/1.1"), "h2"),
    ((b"http/1.1",), "h1"),
    ((b"h3",), "h3"),
    ((), "00"),
    ((b"\x00ab\xff",), "0f"),
])
def test_alpn_code_uses_first_value_or_hex_when_not_alphanumeric(protocols, code):
    extensions = [alpn_ext(*protocols)] if protocols else []
    assert ja4(parse_client_hello(build_hello(extensions=extensions)))[8:10] == code


def test_sni_and_alpn_are_left_out_of_the_extension_hash_only():
    base = [(0x0017, b"")]
    without = ja4(parse_client_hello(build_hello(extensions=base)))
    with_both = ja4(parse_client_hello(build_hello(extensions=base + [sni_ext(b"claude.ai"), alpn_ext(b"h2")])))
    assert without.split("_")[2] == with_both.split("_")[2]
    assert without[6:8] == "01" and with_both[6:8] == "03"


def test_classify_needs_ech_http2_and_many_extensions_for_browser():
    filler = [(0x0100 + i, b"") for i in range(13)]
    browser_like = [(EXT_ECH, b"\x00"), alpn_ext(b"h2", b"http/1.1")] + filler
    assert classify(parse_client_hello(build_hello(extensions=browser_like))) == BROWSER
    assert classify(parse_client_hello(build_hello(extensions=browser_like[1:]))) == SCRIPT
    no_h2 = [(EXT_ECH, b"\x00"), alpn_ext(b"http/1.1")] + filler
    assert classify(parse_client_hello(build_hello(extensions=no_h2))) == UNKNOWN


def test_classify_greased_client_without_ech_is_unknown_not_script():
    greased = build_hello(ciphers=(0x0A0A, 0x1301), extensions=[alpn_ext(b"h2")])
    assert classify(parse_client_hello(greased)) == UNKNOWN


def test_is_grease_matches_rfc_8701_values_only():
    grease = [0x0A0A + 0x1010 * k for k in range(16)]
    assert all(is_grease(v) for v in grease)
    assert not any(is_grease(v) for v in (0x1301, 0x0A0B, 0x0B0B, 0x0000, 0xFE0D))


@pytest.mark.parametrize("data", [
    b"",
    b"\x16\x03\x01",
    b"GET / HTTP/1.1\r\n\r\n",
    b"\x16\x03\x03\x00\x04\x02\x00\x00\x00",
    bytes(range(256)),
], ids=["empty", "header-only", "http", "server-hello", "noise"])
def test_non_client_hello_input_returns_none(data):
    assert parse_client_hello(data) is None
    assert fingerprint(data) is None


@pytest.mark.parametrize("cut", [10, 60, 200, -1])
def test_truncated_client_hello_returns_none(cut):
    assert parse_client_hello(real("chrome")[:cut]) is None


def test_extension_length_past_the_end_returns_none():
    good = build_hello(extensions=[sni_ext(b"claude.ai")])
    message = bytearray(good)
    ext_len_at = len(message) - (2 + 2 + 2 + len(sni_ext(b"claude.ai")[1]))
    message[ext_len_at:ext_len_at + 2] = struct.pack(">H", 0xFFFF)
    assert parse_client_hello(bytes(message)) is None
