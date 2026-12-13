"""Helpers that build complete Ethernet frames for tests."""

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