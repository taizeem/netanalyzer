"""Helpers that build complete Ethernet frames for tests."""
from tests.test_protocols import make_dhcp, make_dns, make_tls
from tests.test_arp import make_arp
from tests.test_ipv4 import make_ipv4
from tests.test_ipv6 import make_ipv6
from tests.test_tcp import make_tcp
from tests.test_transport import seal
from tests.test_udp import make_udp


def eth(ethertype: str, payload: bytes) -> bytes:
    """Ethernet header (broadcast destination, fixed source) + payload."""
    return bytes.fromhex("ffffffffffff" "001122334455" + ethertype) + payload


def tcp_frame(src: str = "192.168.1.10", dst: str = "192.168.1.1", sport: int = 51514,
              dport: int = 443, flags: int = 0x02, payload: bytes = b"") -> bytes:
    segment = seal(make_tcp(src_port=sport, dst_port=dport, flags=flags, payload=payload),
                   src, dst, 6)
    return eth("0800", make_ipv4(payload=segment, src=src, dst=dst, proto=6))


def udp_frame(src: str = "192.168.1.10", dst: str = "192.168.1.1", sport: int = 40000,
              dport: int = 53, payload: bytes = b"") -> bytes:
    datagram = seal(make_udp(payload=payload, src_port=sport, dst_port=dport), src, dst, 17)
    return eth("0800", make_ipv4(payload=datagram, src=src, dst=dst, proto=17))


def tcp6_frame(src: str = "2001:db8::1", dst: str = "2001:db8::2", sport: int = 51514,
               dport: int = 443, flags: int = 0x02, payload: bytes = b"") -> bytes:
    segment = seal(make_tcp(src_port=sport, dst_port=dport, flags=flags, payload=payload),
                   src, dst, 6)
    return eth("86dd", make_ipv6(payload=segment, src=src, dst=dst, next_header=6))


def icmp_frame(src: str = "192.168.1.10", dst: str = "192.168.1.1") -> bytes:
    ping = bytes([8, 0, 0, 0, 0, 1, 0, 1]) + b"abcd"
    return eth("0800", make_ipv4(payload=ping, src=src, dst=dst, proto=1))


def arp_frame() -> bytes:
    return eth("0806", make_arp() + bytes(18))  # who has 192.168.1.1? tell 192.168.1.10

def sample_frames() -> list[tuple[str, bytes]]:
    """One frame per supported protocol (plus a few oddities), in capture order.

    Payloads are synthetic: Wireshark may flag the TLS and DNS content as
    malformed at the application layer, which is expected.
    """
    client, server = "192.168.1.10", "192.168.1.1"
    return [
        ("tcp syn", tcp_frame(flags=0x02)),
        ("tcp syn-ack", tcp_frame(src=server, dst=client, sport=443, dport=51514, flags=0x12)),
        ("http request", tcp_frame(
            dport=80, flags=0x18,
            payload=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")),
        ("http response", tcp_frame(
            src=server, dst=client, sport=80, dport=51514, flags=0x18,
            payload=b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")),
        ("tls client hello", tcp_frame(dport=443, flags=0x18, payload=make_tls())),
        ("dns query", udp_frame(payload=make_dns())),
        ("dns response", udp_frame(
            src=server, dst=client, sport=53, dport=40000,
            payload=make_dns(response=True, an=1))),
        ("dhcp discover", udp_frame(
            src="0.0.0.0", dst="255.255.255.255", sport=68, dport=67, payload=make_dhcp())),
        ("icmp echo", icmp_frame()),
        ("arp request", arp_frame()),
        ("ipv6 tcp", tcp6_frame()),
        ("ipv4 fragment", eth("0800", make_ipv4(payload=bytes(100), proto=17, flags_frag=0x2000))),
        ("unknown ethertype", eth("88cc", bytes(30))),
        ("truncated ip header", eth("0800", b"\x45\x00")),
    ]