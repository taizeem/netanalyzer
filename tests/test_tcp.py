import random
import struct

import pytest

from netanalyzer.tcp import (
    TcpError,
    TcpFlags,
    parse_tcp,
    parse_tcp_options,
)


def make_tcp(
    src_port: int = 51514,
    dst_port: int = 443,
    seq: int = 1000,
    ack: int = 0,
    flags: int = 0x02,  # SYN
    window: int = 64240,
    options: bytes = b"",
    payload: bytes = b"",
    checksum: int = 0,
    urgent: int = 0,
    data_offset: int | None = None,
) -> bytes:
    if data_offset is None:
        data_offset = 5 + len(options) // 4
    offset_byte = (data_offset << 4) | ((flags >> 8) & 1)  # NS rides in byte 12
    header = struct.pack(
        "!HHIIBBHHH",
        src_port, dst_port, seq, ack, offset_byte, flags & 0xFF, window, checksum, urgent,
    )
    return header + options + payload


# MSS 1460, SACK permitted, timestamps, NOP, window scale 7 (20 bytes, as Linux sends)
SYN_OPTIONS = bytes.fromhex("020405b4" "0402" "080a" "0000000000000000" "01" "030307")


def test_parses_all_fields() -> None:
    segment = parse_tcp(
        make_tcp(seq=0xDEADBEEF, ack=0x01020304, flags=0x18, window=502,
                 checksum=0xABCD, urgent=7, payload=b"GET / ")
    )
    assert segment.src_port == 51514 and segment.dst_port == 443
    assert segment.seq == 0xDEADBEEF  # above 2**31: proves the field is unsigned
    assert segment.ack == 0x01020304
    assert segment.data_offset == 5 and segment.header_len == 20
    assert segment.flags == TcpFlags.PSH | TcpFlags.ACK
    assert segment.window == 502
    assert segment.checksum == 0xABCD
    assert segment.urgent_pointer == 7
    assert segment.options == b""
    assert segment.payload == b"GET / "


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        (0x02, "SYN"),
        (0x12, "SYN,ACK"),
        (0x11, "FIN,ACK"),
        (0x04, "RST"),
        (0x14, "RST,ACK"),
        (0x18, "PSH,ACK"),
        (0x29, "FIN,PSH,URG"),  # the "Xmas scan" combination
        (0x00, "none"),  # the "NULL scan" combination
        (0x1FF, "SYN,FIN,RST,PSH,ACK,URG,ECE,CWR,NS"),
    ],
)
def test_flag_names(flags: int, expected: str) -> None:
    assert parse_tcp(make_tcp(flags=flags)).flag_string == expected


def test_ns_flag_comes_from_the_low_bit_of_byte_12() -> None:
    raw = make_tcp(flags=0x100)
    assert raw[12] == 0x51  # data offset 5 in the high nibble, NS in bit 0
    segment = parse_tcp(raw)
    assert segment.flags == TcpFlags.NS
    assert segment.data_offset == 5  # the NS bit must not leak into the offset


def test_options_are_separated_from_the_payload() -> None:
    segment = parse_tcp(make_tcp(options=SYN_OPTIONS, payload=b"abc"))
    assert segment.data_offset == 10 and segment.header_len == 40
    assert segment.options == SYN_OPTIONS
    assert segment.payload == b"abc"


def test_maximum_header_length_is_accepted() -> None:
    segment = parse_tcp(make_tcp(options=b"\x01" * 40))  # data offset 15 = 60 bytes
    assert segment.header_len == 60
    assert len(segment.options) == 40


def test_every_truncation_of_the_header_raises_tcp_error() -> None:
    raw = make_tcp(options=b"\x01\x01\x01\x01", payload=b"abc")  # 24-byte header
    for length in range(24):
        with pytest.raises(TcpError):
            parse_tcp(raw[:length])


@pytest.mark.parametrize("data_offset", [0, 1, 2, 3, 4])
def test_data_offset_below_five_is_rejected(data_offset: int) -> None:
    with pytest.raises(TcpError):
        parse_tcp(make_tcp(data_offset=data_offset))


def test_data_offset_claiming_more_header_than_exists_is_rejected() -> None:
    with pytest.raises(TcpError):
        parse_tcp(make_tcp(data_offset=15))  # claims 60 bytes, only 20 exist


def test_syn_options_decode() -> None:
    options = parse_tcp_options(SYN_OPTIONS)
    assert [str(option) for option in options] == ["MSS=1460", "SACK_PERM", "TS", "WS=7"]
    assert options[2].kind == 8 and len(options[2].data) == 8


def test_empty_options_and_padding() -> None:
    assert parse_tcp_options(b"") == []
    assert parse_tcp_options(b"\x01\x01\x01\x01") == []  # NOPs only


def test_end_of_list_stops_parsing() -> None:
    # NOP, EOL, then bytes that would be an MSS option if we kept going
    assert parse_tcp_options(b"\x01\x00\x02\x04\x05\xb4") == []


@pytest.mark.parametrize(
    "options",
    [
        b"\x02",  # kind with no length byte
        b"\x02\x00",  # length 0: a naive parser loops forever
        b"\x02\x01",  # length 1: shorter than kind + length
        b"\x02\x04\x05",  # length runs past the end
        b"\x01\x01\x08\x0a\x00",  # timestamps claiming 10 bytes, 3 present
    ],
)
def test_malformed_options_raise_tcp_error(options: bytes) -> None:
    with pytest.raises(TcpError):
        parse_tcp_options(options)


def test_random_garbage_never_crashes_the_parser() -> None:
    rng = random.Random(8642)
    parsed = 0
    for _ in range(5000):
        data = rng.randbytes(rng.randint(0, 90))
        try:
            segment = parse_tcp(data)
        except TcpError:
            continue
        parsed += 1
        assert segment.header_len >= 20
        assert len(segment.payload) == len(data) - segment.header_len
        assert segment.flag_string
        try:
            parse_tcp_options(segment.options)
        except TcpError:
            pass
    assert parsed > 0


def test_random_option_bytes_always_terminate() -> None:
    # If the option parser could loop forever, this test would hang instead of finishing.
    rng = random.Random(97531)
    for _ in range(5000):
        try:
            parse_tcp_options(rng.randbytes(rng.randint(0, 40)))
        except TcpError:
            pass