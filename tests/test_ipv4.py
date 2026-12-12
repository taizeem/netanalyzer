import ipaddress
import random
import struct

import pytest

from netanalyzer.ipv4 import IPv4Error, internet_checksum, parse_ipv4


def make_ipv4(
    payload: bytes = b"",
    options: bytes = b"",
    ttl: int = 64,
    proto: int = 6,
    src: str = "192.168.1.10",
    dst: str = "192.168.1.1",
    flags_frag: int = 0x4000,  # DF set, offset 0
    ident: int = 1,
    dscp_ecn: int = 0,
    total_length: int | None = None,
    version: int = 4,
    ihl: int | None = None,
    checksum: int | None = None,
) -> bytes:
    """Build an IPv4 packet, with a correct checksum unless one is given."""
    if ihl is None:
        ihl = 5 + len(options) // 4
    if total_length is None:
        total_length = ihl * 4 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        (version << 4) | ihl, dscp_ecn, total_length, ident, flags_frag,
        ttl, proto, 0,
        ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed,
    ) + options
    if checksum is None:
        checksum = internet_checksum(header)
    header = header[:10] + checksum.to_bytes(2, "big") + header[12:]
    return header + payload


# A widely used textbook header: UDP, DF set, checksum 0xB861
KNOWN_HEADER = bytes.fromhex("45000073000040004011b861c0a80001c0a800c7")


def test_parses_all_fields() -> None:
    packet = parse_ipv4(make_ipv4(payload=b"hello", proto=17, ttl=32, ident=0x1234))
    assert packet.ihl == 5 and packet.header_len == 20
    assert packet.total_length == 25
    assert packet.identification == 0x1234
    assert packet.ttl == 32
    assert packet.protocol == 17 and packet.protocol_name == "UDP"
    assert packet.src == ipaddress.IPv4Address("192.168.1.10")
    assert packet.dst == ipaddress.IPv4Address("192.168.1.1")
    assert packet.payload == b"hello"
    assert packet.options == b""
    assert packet.checksum_ok


def test_known_header_from_the_textbook_example() -> None:
    packet = parse_ipv4(KNOWN_HEADER + bytes(95))
    assert packet.total_length == 115
    assert packet.dont_fragment and not packet.more_fragments
    assert packet.ttl == 64 and packet.protocol == 17
    assert packet.checksum == 0xB861 and packet.checksum_ok
    assert str(packet.src) == "192.168.0.1"
    assert str(packet.dst) == "192.168.0.199"
    assert len(packet.payload) == 95


def test_internet_checksum_values() -> None:
    zeroed = KNOWN_HEADER[:10] + b"\x00\x00" + KNOWN_HEADER[12:]
    assert internet_checksum(zeroed) == 0xB861  # computing the checksum
    assert internet_checksum(KNOWN_HEADER) == 0  # verifying a valid header
    assert internet_checksum(b"\x01") == 0xFEFF  # odd length: padded with a zero byte


def test_corrupted_header_is_reported_not_rejected() -> None:
    raw = bytearray(make_ipv4())
    raw[8] ^= 0x01  # flip one bit of the TTL; the stored checksum no longer matches
    packet = parse_ipv4(bytes(raw))
    assert packet.ttl == 65
    assert not packet.checksum_ok


def test_dscp_and_ecn_are_split_from_the_tos_byte() -> None:
    packet = parse_ipv4(make_ipv4(dscp_ecn=0b10111001))
    assert packet.dscp == 46  # 0b101110
    assert packet.ecn == 1  # 0b01


@pytest.mark.parametrize(
    ("flags_frag", "df", "mf", "offset", "is_fragment"),
    [
        (0x4000, True, False, 0, False),  # DF only: not a fragment
        (0x0000, False, False, 0, False),  # whole datagram
        (0x2000, False, True, 0, True),  # first fragment
        (0x20B9, False, True, 1480, True),  # middle fragment: 185 * 8 bytes
        (0x00B9, False, False, 1480, True),  # last fragment: MF clear, offset > 0
    ],
)
def test_flags_and_fragment_offset(
    flags_frag: int, df: bool, mf: bool, offset: int, is_fragment: bool
) -> None:
    packet = parse_ipv4(make_ipv4(flags_frag=flags_frag))
    assert packet.dont_fragment is df
    assert packet.more_fragments is mf
    assert packet.fragment_offset == offset
    assert packet.is_fragment is is_fragment


def test_options_are_separated_from_the_payload() -> None:
    options = b"\x01\x01\x01\x00"  # NOP NOP NOP End-of-options
    packet = parse_ipv4(make_ipv4(payload=b"abcd", options=options))
    assert packet.ihl == 6 and packet.header_len == 24
    assert packet.options == options
    assert packet.payload == b"abcd"
    assert packet.checksum_ok


def test_ethernet_padding_is_trimmed_using_total_length() -> None:
    packet = parse_ipv4(make_ipv4(payload=b"12345678") + bytes(18))
    assert packet.payload == b"12345678"


def test_every_truncation_raises_ipv4_error() -> None:
    raw = make_ipv4(payload=b"x" * 10)
    for length in range(len(raw)):
        with pytest.raises(IPv4Error):
            parse_ipv4(raw[:length])


@pytest.mark.parametrize("ihl", [0, 1, 2, 3, 4])
def test_ihl_below_five_is_rejected(ihl: int) -> None:
    with pytest.raises(IPv4Error):
        parse_ipv4(make_ipv4(ihl=ihl, total_length=20))


def test_ihl_claiming_more_header_than_exists_is_rejected() -> None:
    with pytest.raises(IPv4Error):
        parse_ipv4(make_ipv4(ihl=15))  # claims 60 header bytes, only 20 exist


def test_total_length_smaller_than_header_is_rejected() -> None:
    with pytest.raises(IPv4Error):
        parse_ipv4(make_ipv4(payload=b"x" * 30, total_length=19))


def test_total_length_larger_than_buffer_is_rejected() -> None:
    with pytest.raises(IPv4Error):
        parse_ipv4(make_ipv4(payload=b"x" * 10, total_length=500))


def test_wrong_version_is_rejected() -> None:
    with pytest.raises(IPv4Error):
        parse_ipv4(make_ipv4(version=6))


@pytest.mark.parametrize(
    ("number", "name"), [(1, "ICMP"), (6, "TCP"), (17, "UDP"), (253, "proto 253")]
)
def test_protocol_names(number: int, name: str) -> None:
    assert parse_ipv4(make_ipv4(proto=number)).protocol_name == name


def test_random_garbage_never_crashes_the_parser() -> None:
    rng = random.Random(2468)
    parsed = 0
    for _ in range(5000):
        data = bytearray(rng.randbytes(rng.randint(0, 80)))
        if data and rng.random() < 0.7:
            data[0] = 0x40 | rng.randint(0, 15)  # make it look like IPv4
        if len(data) >= 4 and rng.random() < 0.5:
            data[2:4] = len(data).to_bytes(2, "big")  # plausible total length
        try:
            packet = parse_ipv4(bytes(data))
        except IPv4Error:
            continue
        parsed += 1
        assert packet.header_len >= 20
        assert len(packet.payload) == packet.total_length - packet.header_len
        assert str(packet.src) and packet.protocol_name
    assert parsed > 0  # the fuzzer must actually reach the success path