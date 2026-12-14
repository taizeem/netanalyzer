"""Compare our parsers with Scapy's on the same bytes. Scapy is used for testing only."""

import pytest

pytest.importorskip("scapy.all")  # the whole module is skipped if Scapy is not installed

from scapy.layers.inet import IP, TCP, UDP  # noqa: E402
from scapy.layers.inet6 import IPv6  # noqa: E402
from scapy.layers.l2 import ARP, Ether  # noqa: E402

from netanalyzer.arp import parse_arp  # noqa: E402
from netanalyzer.ethernet import format_mac, parse_ethernet  # noqa: E402
from netanalyzer.ipv4 import parse_ipv4  # noqa: E402
from netanalyzer.ipv6 import parse_ipv6  # noqa: E402
from netanalyzer.tcp import parse_tcp  # noqa: E402
from netanalyzer.udp import parse_udp  # noqa: E402
from tests.frames import arp_frame, eth, icmp_frame, tcp_frame, udp_frame  # noqa: E402
from tests.test_ipv4 import make_ipv4  # noqa: E402
from tests.test_ipv6 import make_ipv6  # noqa: E402
from tests.test_tcp import make_tcp  # noqa: E402
from tests.test_transport import seal  # noqa: E402


@pytest.mark.parametrize("flags", [0x02, 0x12, 0x10, 0x18, 0x11, 0x04, 0x29, 0x00])
def test_tcp_over_ipv4_matches_scapy(flags: int) -> None:
    frame = tcp_frame(flags=flags, payload=b"data" if flags == 0x18 else b"")
    ethernet = parse_ethernet(frame)
    ip = parse_ipv4(ethernet.payload)
    tcp = parse_tcp(ip.payload)
    theirs = Ether(frame)

    assert theirs.type == ethernet.ethertype
    assert theirs.src == format_mac(ethernet.src_mac)
    assert theirs.dst == format_mac(ethernet.dst_mac)
    assert theirs[IP].src == str(ip.src) and theirs[IP].dst == str(ip.dst)
    assert theirs[IP].ttl == ip.ttl and theirs[IP].proto == ip.protocol
    assert theirs[IP].id == ip.identification and theirs[IP].ihl == ip.ihl
    assert theirs[IP].len == ip.total_length and theirs[IP].chksum == ip.checksum
    assert theirs[TCP].sport == tcp.src_port and theirs[TCP].dport == tcp.dst_port
    assert theirs[TCP].seq == tcp.seq and theirs[TCP].ack == tcp.ack
    assert theirs[TCP].window == tcp.window and theirs[TCP].chksum == tcp.checksum
    assert int(theirs[TCP].flags) == int(tcp.flags)
    assert bytes(theirs[TCP].payload) == tcp.payload


def test_udp_matches_scapy() -> None:
    frame = udp_frame(payload=b"hello")
    udp = parse_udp(parse_ipv4(parse_ethernet(frame).payload).payload)
    theirs = Ether(frame)[UDP]
    assert (theirs.sport, theirs.dport) == (udp.src_port, udp.dst_port)
    assert theirs.len == udp.length and theirs.chksum == udp.checksum


def test_ipv6_matches_scapy() -> None:
    segment = seal(make_tcp(), "2001:db8::1", "2001:db8::2", 6)
    frame = eth("86dd", make_ipv6(payload=segment, traffic_class=0xB8, flow_label=0xABCDE))
    ip = parse_ipv6(parse_ethernet(frame).payload)
    theirs = Ether(frame)[IPv6]
    assert theirs.src == str(ip.src) and theirs.dst == str(ip.dst)
    assert theirs.tc == ip.traffic_class == 0xB8
    assert theirs.fl == ip.flow_label == 0xABCDE
    assert theirs.plen == ip.payload_length
    assert theirs.nh == ip.next_header and theirs.hlim == ip.hop_limit


def test_arp_matches_scapy() -> None:
    frame = arp_frame()
    arp = parse_arp(parse_ethernet(frame).payload)
    theirs = Ether(frame)[ARP]
    assert theirs.op == arp.opcode
    assert theirs.psrc == str(arp.sender_ip) and theirs.pdst == str(arp.target_ip)
    assert theirs.hwsrc == format_mac(arp.sender_mac)
    assert theirs.hwdst == format_mac(arp.target_mac)


def test_fragment_fields_match_scapy() -> None:
    frame = eth("0800", make_ipv4(payload=bytes(40), proto=17, flags_frag=0x20B9))
    ip = parse_ipv4(parse_ethernet(frame).payload)
    theirs = Ether(frame)[IP]
    assert theirs.frag * 8 == ip.fragment_offset == 1480  # offset is in 8-byte units
    assert int(theirs.flags) == ip.flags == 0b001  # MF only
    assert ip.is_fragment


def test_ip_header_checksum_agrees_with_scapys_recomputation() -> None:
    def scapy_checksum_matches(frame: bytes) -> bool:
        packet = Ether(frame)[IP]
        stored = packet.chksum
        del packet.chksum  # Scapy recomputes a deleted checksum when it serializes
        return IP(bytes(packet)).chksum == stored

    good = icmp_frame()
    assert parse_ipv4(parse_ethernet(good).payload).checksum_ok
    assert scapy_checksum_matches(good)

    bad = eth("0800", make_ipv4(payload=bytes([8, 0, 0, 0, 0, 1, 0, 1]), proto=1, checksum=0xFFFF))
    assert not parse_ipv4(parse_ethernet(bad).payload).checksum_ok
    assert not scapy_checksum_matches(bad)