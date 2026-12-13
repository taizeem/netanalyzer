import random
import struct

import pytest

from netanalyzer.udp import UdpError, parse_udp


def make_udp(
    payload: bytes = b"",
    src_port: int = 40000,
    dst_port: int = 53,
    length: int | None = None,
    checksum: int = 0,
) -> bytes:
    if length is None:
        length = 8 + len(payload)
    return struct.pack("!HHHH", src_port, dst_port, length, checksum) + payload


def test_parses_all_fields() -> None:
    datagram = parse_udp(make_udp(payload=b"hello", checksum=0x1234))
    assert datagram.src_port == 40000 and datagram.dst_port == 53
    assert datagram.length == 13
    assert datagram.checksum == 0x1234
    assert datagram.payload == b"hello"


def test_ports_are_read_in_network_byte_order() -> None:
    raw = make_udp(dst_port=53)
    assert raw[2:4] == b"\x00\x35"  # 0x0035, not 0x3500
    assert parse_udp(raw).dst_port == 53


def test_empty_payload_is_valid() -> None:
    assert parse_udp(make_udp()).payload == b""


def test_trailing_padding_is_trimmed_using_the_length_field() -> None:
    assert parse_udp(make_udp(payload=b"abc") + bytes(18)).payload == b"abc"


def test_every_truncation_raises_udp_error() -> None:
    raw = make_udp(payload=b"x" * 5)
    for length in range(len(raw)):
        with pytest.raises(UdpError):
            parse_udp(raw[:length])


@pytest.mark.parametrize("length", range(8))
def test_length_below_header_size_is_rejected(length: int) -> None:
    with pytest.raises(UdpError):
        parse_udp(make_udp(payload=b"x" * 10, length=length))


def test_length_larger_than_buffer_is_rejected() -> None:
    with pytest.raises(UdpError):
        parse_udp(make_udp(payload=b"x" * 10, length=500))


def test_random_garbage_never_crashes_the_parser() -> None:
    rng = random.Random(1122)
    parsed = 0
    for _ in range(5000):
        data = bytearray(rng.randbytes(rng.randint(0, 40)))
        if len(data) >= 6 and rng.random() < 0.5:
            data[4:6] = len(data).to_bytes(2, "big")  # plausible length field
        try:
            datagram = parse_udp(bytes(data))
        except UdpError:
            continue
        parsed += 1
        assert len(datagram.payload) == datagram.length - 8
    assert parsed > 0