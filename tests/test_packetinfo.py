import ipaddress
import random

from netanalyzer.ethernet import EtherType
from netanalyzer.ipproto import IpProtocol
from netanalyzer.packetinfo import PacketInfo, extract_info
from netanalyzer.tcp import TcpFlags
from tests.frames import arp_frame, eth, icmp_frame, tcp6_frame, tcp_frame, udp_frame
from tests.test_ipv4 import make_ipv4
from tests.test_ipv6 import make_ipv6
from tests.test_protocols import make_dns, make_tls
from tests.test_tcp import make_tcp


def test_tcp_frame_fields() -> None:
    info = extract_info(tcp_frame(flags=0x12))
    assert info.ethertype == EtherType.IPV4
    assert info.src_ip == ipaddress.IPv4Address("192.168.1.10")
    assert info.dst_ip == ipaddress.IPv4Address("192.168.1.1")
    assert info.ip_protocol == IpProtocol.TCP
    assert (info.src_port, info.dst_port) == (51514, 443)
    assert info.tcp_flags == TcpFlags.SYN | TcpFlags.ACK
    assert not info.is_fragment


def test_a_port_alone_is_not_a_verified_application_protocol() -> None:
    assert extract_info(tcp_frame(dport=443)).app_protocol is None  # only a "TLS?" hint


def test_application_protocols_come_from_payload_signatures() -> None:
    http = extract_info(tcp_frame(dport=8081, flags=0x18, payload=b"GET / HTTP/1.1\r\n\r\n"))
    assert http.app_protocol == "http"
    assert extract_info(tcp_frame(dport=8443, payload=make_tls())).app_protocol == "tls"
    assert extract_info(udp_frame(payload=make_dns())).app_protocol == "dns"


def test_udp_frame_has_ports_but_no_tcp_flags() -> None:
    info = extract_info(udp_frame(sport=40000, dport=53))
    assert info.ip_protocol == IpProtocol.UDP
    assert (info.src_port, info.dst_port) == (40000, 53)
    assert info.tcp_flags is None


def test_ipv6_tcp_frame() -> None:
    info = extract_info(tcp6_frame())
    assert info.ethertype == EtherType.IPV6
    assert info.src_ip == ipaddress.IPv6Address("2001:db8::1")
    assert info.ip_protocol == IpProtocol.TCP
    assert (info.src_port, info.dst_port) == (51514, 443)


def test_icmp_has_no_ports() -> None:
    info = extract_info(icmp_frame())
    assert info.ip_protocol == IpProtocol.ICMP
    assert info.src_port is None and info.dst_port is None


def test_arp_uses_sender_and_target_ip() -> None:
    info = extract_info(arp_frame())
    assert info.ethertype == EtherType.ARP
    assert info.src_ip == ipaddress.IPv4Address("192.168.1.10")
    assert info.dst_ip == ipaddress.IPv4Address("192.168.1.1")
    assert info.ip_protocol is None


def test_ip_fragments_have_a_protocol_but_no_ports() -> None:
    info = extract_info(eth("0800", make_ipv4(payload=make_tcp(), flags_frag=0x2000)))
    assert info.is_fragment
    assert info.ip_protocol == IpProtocol.TCP
    assert info.src_port is None and info.tcp_flags is None


def test_ipv6_extension_header_hides_the_transport_layer() -> None:
    info = extract_info(eth("86dd", make_ipv6(next_header=0, payload=make_tcp())))
    assert info.ip_protocol == 0  # hop-by-hop; we do not walk the chain
    assert info.src_port is None


def test_unknown_ethertype_keeps_only_the_ethertype() -> None:
    assert extract_info(eth("88cc", bytes(20))) == PacketInfo(ethertype=0x88CC)


def test_malformed_frames_keep_whatever_layers_parsed() -> None:
    assert extract_info(b"") == PacketInfo()
    assert extract_info(b"\x01\x02\x03") == PacketInfo()
    bad_ip = extract_info(eth("0800", b"\x45\x00"))
    assert bad_ip == PacketInfo(ethertype=EtherType.IPV4)
    bad_tcp = extract_info(eth("0800", make_ipv4(payload=b"\x00\x01")))
    assert bad_tcp.ip_protocol == IpProtocol.TCP
    assert bad_tcp.src_ip is not None and bad_tcp.src_port is None


def test_mutated_frames_never_crash_extraction() -> None:
    rng = random.Random(31337)
    samples = [
        tcp_frame(payload=b"GET / HTTP/1.1\r\n\r\n"), tcp6_frame(), udp_frame(payload=make_dns()),
        icmp_frame(), arp_frame(),
    ]
    for _ in range(4000):
        data = bytearray(rng.choice(samples))
        for _ in range(rng.randint(0, 4)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        assert isinstance(extract_info(bytes(data[: rng.randint(0, len(data))])), PacketInfo)