import ipaddress
import random
import struct

import pytest

from netanalyzer.ipv6 import IPv6Error, parse_ipv6


def make_ipv6(
    payload: bytes = b"",
    next_header: int = 6,
    hop_limit: int = 64,
    traffic_class: int = 0,
    flow_label: int = 0,
    src: str = "2001:db8::1",
    dst: str = "2001:db8::2",
    payload_length: int | None = None,
    version: int = 6,
) -> bytes:
    if payload_length is None:
        payload_length = len(payload)
    first_word = (version << 28) | (traffic_class << 20) | flow_label
    header = struct.pack(
        "!IHBB16s16s",
        first_word, payload_length, next_header, hop_limit,
        ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed,
    )
    return header + payload


def test_first_word_packs_version_class_and_flow_label() -> None:
    raw = make_ipv6(traffic_class=0xB8, flow_label=0xABCDE)
    assert raw[:4].hex() == "6b8abcde"  # 6 | b8 | abcde


def test_parses_all_fields() -> None:
    packet = parse_ipv6(
        make_ipv6(payload=b"hello", next_header=17, hop_limit=255,
                  traffic_class=0xB8, flow_label=0xABCDE)
    )
    assert packet.traffic_class == 0xB8
    assert packet.flow_label == 0xABCDE
    assert packet.payload_length == 5
    assert packet.next_header == 17 and packet.next_header_name == "UDP"
    assert packet.hop_limit == 255
    assert packet.src == ipaddress.IPv6Address("2001:db8::1")
    assert packet.dst == ipaddress.IPv6Address("2001:db8::2")
    assert packet.payload == b"hello"


def test_addresses_print_in_compressed_form() -> None:
    packet = parse_ipv6(make_ipv6(src="fe80::1", dst="ff02::1"))
    assert str(packet.src) == "fe80::1"
    assert str(packet.dst) == "ff02::1"


def test_trailing_padding_is_trimmed_using_payload_length() -> None:
    packet = parse_ipv6(make_ipv6(payload=b"12345678") + bytes(10))
    assert packet.payload == b"12345678"


def test_empty_payload_is_valid() -> None:
    assert parse_ipv6(make_ipv6()).payload == b""


def test_every_truncation_raises_ipv6_error() -> None:
    raw = make_ipv6(payload=b"x" * 8)
    for length in range(len(raw)):
        with pytest.raises(IPv6Error):
            parse_ipv6(raw[:length])


def test_payload_length_larger_than_buffer_is_rejected() -> None:
    with pytest.raises(IPv6Error):
        parse_ipv6(make_ipv6(payload=b"x" * 8, payload_length=60000))


def test_wrong_version_is_rejected() -> None:
    with pytest.raises(IPv6Error):
        parse_ipv6(make_ipv6(version=4))


@pytest.mark.parametrize(
    ("number", "name"),
    [(6, "TCP"), (17, "UDP"), (58, "ICMPv6"), (0, "IPv6-HopByHop"),
     (43, "IPv6-Route"), (44, "IPv6-Frag"), (99, "proto 99")],
)
def test_next_header_names(number: int, name: str) -> None:
    assert parse_ipv6(make_ipv6(next_header=number)).next_header_name == name


def test_random_garbage_never_crashes_the_parser() -> None:
    rng = random.Random(1357)
    parsed = 0
    for _ in range(5000):
        data = bytearray(rng.randbytes(rng.randint(0, 100)))
        if data and rng.random() < 0.7:
            data[0] = 0x60 | rng.randint(0, 15)
        if len(data) >= 40 and rng.random() < 0.5:
            data[4:6] = (len(data) - 40).to_bytes(2, "big")
        try:
            packet = parse_ipv6(bytes(data))
        except IPv6Error:
            continue
        parsed += 1
        assert len(packet.payload) == packet.payload_length
        assert str(packet.src) and packet.next_header_name
    assert parsed > 0