import random

import pytest

from netanalyzer.packetinfo import PacketInfo
from netanalyzer.records import PacketRecord, build_record, classify
from tests.frames import arp_frame, eth, icmp_frame, tcp6_frame, tcp_frame, udp_frame
from tests.test_ipv4 import make_ipv4
from tests.test_protocols import make_dns
from tests.test_tcp import make_tcp


@pytest.mark.parametrize(
    ("info", "expected"),
    [
        (PacketInfo(), "Malformed"),
        (PacketInfo(ethertype=0x0806), "ARP"),
        (PacketInfo(ethertype=0x0800), "IPv4"),  # claims IPv4 but nothing deeper parsed
        (PacketInfo(ethertype=0x86DD), "IPv6"),
        (PacketInfo(ethertype=0x0040), "802.3"),
        (PacketInfo(ethertype=0x88CC), "0x88cc"),
        (PacketInfo(ethertype=0x0800, ip_protocol=6), "TCP"),
        (PacketInfo(ethertype=0x0800, ip_protocol=17), "UDP"),
        (PacketInfo(ethertype=0x0800, ip_protocol=1), "ICMP"),
        (PacketInfo(ethertype=0x86DD, ip_protocol=58), "ICMPv6"),
        (PacketInfo(ethertype=0x86DD, ip_protocol=0), "IPv6-HopByHop"),
        (PacketInfo(ethertype=0x0800, ip_protocol=47), "proto 47"),
        (PacketInfo(ethertype=0x0800, ip_protocol=6, app_protocol="tls"), "TLS"),
        (PacketInfo(ethertype=0x0800, ip_protocol=17, app_protocol="dns"), "DNS"),
    ],
)
def test_classify_picks_the_highest_verified_layer(info: PacketInfo, expected: str) -> None:
    assert classify(info) == expected


def test_tcp_record() -> None:
    record = build_record(7, 123.5, tcp_frame())
    assert record.number == 7 and record.timestamp == 123.5
    assert record.length == len(tcp_frame())
    assert (record.src, record.dst) == ("192.168.1.10", "192.168.1.1")
    assert record.protocol == "TCP"  # port 443 alone is only a hint, so not "TLS"
    assert (record.src_port, record.dst_port) == (51514, 443)
    assert record.summary == "51514 -> 443 [SYN] seq=1000 ack=0 win=64240 len=0  => TLS?"


def test_application_protocol_replaces_the_transport_name() -> None:
    record = build_record(1, 0.0, udp_frame(payload=make_dns()))
    assert record.protocol == "DNS"
    assert record.summary.endswith("=> DNS query A example.com")


def test_ipv6_record() -> None:
    record = build_record(1, 0.0, tcp6_frame())
    assert (record.src, record.dst) == ("2001:db8::1", "2001:db8::2")
    assert record.protocol == "TCP" and record.dst_port == 443


def test_arp_record_uses_ip_addresses_and_has_no_ports() -> None:
    record = build_record(1, 0.0, arp_frame())
    assert record.protocol == "ARP"
    assert (record.src, record.dst) == ("192.168.1.10", "192.168.1.1")
    assert record.src_port is None and record.dst_port is None
    assert record.summary == "who has 192.168.1.1? tell 192.168.1.10"


def test_icmp_record() -> None:
    record = build_record(1, 0.0, icmp_frame())
    assert record.protocol == "ICMP" and record.summary == "echo request"


def test_unknown_ip_protocol_summary_falls_back_to_ttl() -> None:
    record = build_record(1, 0.0, eth("0800", make_ipv4(payload=b"x" * 20, proto=47)))
    assert record.protocol == "proto 47" and record.summary == "ttl=64"


def test_fragments_have_no_ports_and_say_so() -> None:
    record = build_record(1, 0.0, eth("0800", make_ipv4(payload=make_tcp(), flags_frag=0x2000)))
    assert record.protocol == "TCP"
    assert record.src_port is None
    assert record.summary.startswith("fragment(id=1, offset=0, more=True)")


def test_frames_without_ip_show_mac_addresses() -> None:
    record = build_record(1, 0.0, eth("88cc", bytes(20)))
    assert (record.src, record.dst) == ("00:11:22:33:44:55", "ff:ff:ff:ff:ff:ff")
    assert record.protocol == "0x88cc" and record.summary == ""


def test_bad_ip_header_falls_back_to_mac_addresses() -> None:
    record = build_record(1, 0.0, eth("0800", b"\x45\x00"))
    assert record.protocol == "IPv4"
    assert record.src == "00:11:22:33:44:55"
    assert record.summary.startswith("[bad IPv4:")


def test_frame_too_short_for_ethernet() -> None:
    record = build_record(1, 0.0, b"\x01\x02")
    assert (record.src, record.dst, record.protocol) == ("-", "-", "Malformed")
    assert record.summary.startswith("[malformed:")


def test_a_precomputed_info_is_used_as_given() -> None:
    record = build_record(1, 0.0, tcp_frame(), PacketInfo(ethertype=0x0806))
    assert record.protocol == "ARP"  # proves build_record did not re-extract


def test_mutated_frames_never_crash_and_always_print_safely() -> None:
    rng = random.Random(9090)
    samples = [
        tcp_frame(payload=b"GET /x HTTP/1.1\r\n\r\n"), tcp6_frame(),
        udp_frame(payload=make_dns()), icmp_frame(), arp_frame(),
    ]
    for _ in range(4000):
        data = bytearray(rng.choice(samples))
        for _ in range(rng.randint(0, 4)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        record = build_record(1, 0.0, bytes(data[: rng.randint(0, len(data))]))
        assert isinstance(record, PacketRecord)
        assert record.src and record.dst and record.protocol
        assert record.summary.isascii() and record.summary.isprintable()