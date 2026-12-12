import ipaddress
import random
import struct

import pytest

from netanalyzer.arp import (
    ARP_PACKET_LEN,
    ArpError,
    UnsupportedArpError,
    parse_arp,
)

MAC_A = bytes.fromhex("001122334455")
MAC_B = bytes.fromhex("aabbccddeeff")
ZERO_MAC = bytes(6)


def make_arp(
    opcode: int = 1,
    sender_mac: bytes = MAC_A,
    sender_ip: str = "192.168.1.10",
    target_mac: bytes = ZERO_MAC,
    target_ip: str = "192.168.1.1",
    htype: int = 1,
    ptype: int = 0x0800,
    hlen: int = 6,
    plen: int = 4,
) -> bytes:
    return struct.pack(
        "!HHBBH6s4s6s4s",
        htype, ptype, hlen, plen, opcode,
        sender_mac, ipaddress.IPv4Address(sender_ip).packed,
        target_mac, ipaddress.IPv4Address(target_ip).packed,
    )


def test_parses_a_request() -> None:
    packet = parse_arp(make_arp())
    assert packet.opcode == 1
    assert packet.opcode_name == "request"
    assert packet.sender_mac == MAC_A
    assert packet.sender_ip == ipaddress.IPv4Address("192.168.1.10")
    assert packet.target_mac == ZERO_MAC
    assert packet.target_ip == ipaddress.IPv4Address("192.168.1.1")
    assert packet.summary == "who has 192.168.1.1? tell 192.168.1.10"


def test_parses_a_reply() -> None:
    packet = parse_arp(make_arp(opcode=2, sender_mac=MAC_B, sender_ip="192.168.1.1", target_mac=MAC_A, target_ip="192.168.1.10"))
    assert packet.opcode_name == "reply"
    assert packet.summary == "192.168.1.1 is at aa:bb:cc:dd:ee:ff"


def test_probe_is_detected() -> None:
    packet = parse_arp(make_arp(sender_ip="0.0.0.0", target_ip="192.168.1.50"))
    assert packet.is_probe
    assert packet.summary == "probe: is 192.168.1.50 in use?"


def test_gratuitous_arp_is_detected() -> None:
    packet = parse_arp(make_arp(sender_ip="192.168.1.10", target_ip="192.168.1.10"))
    assert packet.is_gratuitous
    assert packet.summary.startswith("gratuitous:")


def test_unknown_opcode_does_not_crash() -> None:
    packet = parse_arp(make_arp(opcode=99))
    assert packet.opcode_name == "opcode 99"
    assert "192.168.1.10" in packet.summary


@pytest.mark.parametrize("length", range(ARP_PACKET_LEN))
def test_every_truncation_raises_arp_error(length: int) -> None:
    with pytest.raises(ArpError):
        parse_arp(make_arp()[:length])


def test_ethernet_padding_after_the_packet_is_ignored() -> None:
    padded = make_arp() + bytes(18)  # Ethernet pads the 28-byte ARP up to 46
    assert parse_arp(padded) == parse_arp(make_arp())


@pytest.mark.parametrize(
    "overrides",
    [
        {"htype": 6},       # IEEE 802 instead of Ethernet
        {"ptype": 0x86DD},  # IPv6 protocol addresses
        {"hlen": 16},       # lying hardware address length
        {"plen": 255},      # lying protocol address length
    ],
)
def test_unsupported_or_lying_headers_are_rejected(overrides: dict[str, int]) -> None:
    with pytest.raises(UnsupportedArpError):
        parse_arp(make_arp(**overrides))


def test_unsupported_is_a_kind_of_arp_error() -> None:
    assert issubclass(UnsupportedArpError, ArpError)


def test_random_garbage_never_crashes_the_parser() -> None:
    rng = random.Random(4321)
    for _ in range(2000):
        data = rng.randbytes(rng.randint(0, 60))
        try:
            packet = parse_arp(data)
        except ArpError:
            continue
        assert packet.summary  # a successful parse always produces a summary