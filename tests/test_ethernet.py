import random

import pytest

from netanalyzer.ethernet import (
    ETHERNET_HEADER_LEN,
    EtherType,
    MalformedFrameError,
    format_mac,
    parse_ethernet,
)

DST = bytes.fromhex("ffffffffffff")
SRC = bytes.fromhex("001122334455")


def make_frame(dst: bytes = DST, src: bytes = SRC, ethertype: int = 0x0800, payload: bytes = b"") -> bytes:
    return dst + src + ethertype.to_bytes(2, "big") + payload


def test_parses_all_fields() -> None:
    frame = parse_ethernet(make_frame(ethertype=0x0806, payload=b"hello"))
    assert frame.dst_mac == DST
    assert frame.src_mac == SRC
    assert frame.ethertype == EtherType.ARP
    assert frame.payload == b"hello"


def test_header_only_frame_has_empty_payload() -> None:
    frame = parse_ethernet(make_frame())
    assert len(make_frame()) == ETHERNET_HEADER_LEN
    assert frame.payload == b""


@pytest.mark.parametrize("length", range(ETHERNET_HEADER_LEN))
def test_truncated_frames_raise_malformed_error(length: int) -> None:
    with pytest.raises(MalformedFrameError):
        parse_ethernet(bytes(length))


def test_broadcast_is_not_reported_as_multicast() -> None:
    frame = parse_ethernet(make_frame(dst=DST))
    assert frame.is_broadcast
    assert not frame.is_multicast


def test_multicast_and_unicast_detection() -> None:
    ipv6_multicast = parse_ethernet(make_frame(dst=bytes.fromhex("333300000001")))
    assert ipv6_multicast.is_multicast and not ipv6_multicast.is_broadcast
    unicast = parse_ethernet(make_frame(dst=bytes.fromhex("021122334455")))
    assert not unicast.is_multicast and not unicast.is_broadcast


@pytest.mark.parametrize(
    ("ethertype", "name"),
    [
        (0x0800, "IPv4"),
        (0x86DD, "IPv6"),
        (0x0806, "ARP"),
        (0x1234, "0x1234"),
        (0x0040, "802.3 length"),
    ],
)
def test_ethertype_names(ethertype: int, name: str) -> None:
    assert parse_ethernet(make_frame(ethertype=ethertype)).ethertype_name == name


def test_ethertype_is_read_in_network_byte_order() -> None:
    # bytes 08 00 must be 0x0800 (IPv4), not 0x0008
    assert parse_ethernet(make_frame(ethertype=0x0800)).ethertype == 0x0800


def test_padding_is_kept_in_the_payload() -> None:
    # Ethernet pads short frames with zeros; only the IP layer knows the true length.
    frame = parse_ethernet(make_frame(payload=b"\x45" + bytes(45)))
    assert len(frame.payload) == 46


def test_real_loopback_frame_from_ping() -> None:
    raw = bytes(12) + bytes.fromhex("0800") + bytes.fromhex("45000054")
    frame = parse_ethernet(raw)
    assert format_mac(frame.src_mac) == "00:00:00:00:00:00"
    assert frame.ethertype == EtherType.IPV4
    assert frame.payload[0] >> 4 == 4  # IPv4 version nibble


def test_format_mac() -> None:
    assert format_mac(SRC) == "00:11:22:33:44:55"


def test_random_garbage_never_crashes_the_parser() -> None:
    rng = random.Random(1234)  # fixed seed: failures are reproducible
    for _ in range(1000):
        data = rng.randbytes(rng.randint(0, 100))
        try:
            frame = parse_ethernet(data)
        except MalformedFrameError:
            assert len(data) < ETHERNET_HEADER_LEN
        else:
            assert len(data) >= ETHERNET_HEADER_LEN
            assert frame.ethertype_name  # property works for any value