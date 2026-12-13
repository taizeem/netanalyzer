import ipaddress

from netanalyzer.ipproto import IpProtocol
from netanalyzer.transport import pseudo_header, verify_transport_checksum
from tests.test_tcp import make_tcp
from tests.test_udp import make_udp


def reference_checksum(data: bytes) -> int:
    """Slow, obvious ones' complement checksum, written independently of the real one."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def seal(segment: bytes, src: str, dst: str, proto: int) -> bytes:
    """Return the TCP (proto 6) or UDP (proto 17) segment with a correct checksum."""
    offset = 16 if proto == 6 else 6  # where the checksum field lives
    zeroed = segment[:offset] + b"\x00\x00" + segment[offset + 2 :]
    s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if isinstance(s, ipaddress.IPv4Address):
        pseudo = s.packed + d.packed + bytes([0, proto]) + len(zeroed).to_bytes(2, "big")
    else:
        pseudo = s.packed + d.packed + len(zeroed).to_bytes(4, "big") + bytes(3) + bytes([proto])
    checksum = reference_checksum(pseudo + zeroed)
    return segment[:offset] + checksum.to_bytes(2, "big") + segment[offset + 2 :]


V4_SRC, V4_DST = "192.168.1.10", "192.168.1.1"
V6_SRC, V6_DST = "2001:db8::1", "2001:db8::2"


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return ipaddress.ip_address(text)


def test_ipv4_pseudo_header_layout() -> None:
    header = pseudo_header(_ip(V4_SRC), _ip(V4_DST), 6, 20)
    assert header == bytes.fromhex("c0a8010a" "c0a80101" "0006" "0014")
    assert len(header) == 12


def test_ipv6_pseudo_header_layout() -> None:
    header = pseudo_header(_ip(V6_SRC), _ip(V6_DST), 17, 8)
    assert len(header) == 40
    assert header[32:] == bytes.fromhex("00000008" "000000" "11")


def test_valid_tcp_over_ipv4_verifies() -> None:
    segment = seal(make_tcp(payload=b"hello"), V4_SRC, V4_DST, 6)
    assert verify_transport_checksum(_ip(V4_SRC), _ip(V4_DST), IpProtocol.TCP, segment)


def test_odd_length_segment_verifies() -> None:
    segment = seal(make_tcp(payload=b"abc"), V4_SRC, V4_DST, 6)  # 23 bytes
    assert len(segment) % 2 == 1
    assert verify_transport_checksum(_ip(V4_SRC), _ip(V4_DST), IpProtocol.TCP, segment)


def test_valid_udp_over_ipv6_verifies() -> None:
    segment = seal(make_udp(payload=b"hi"), V6_SRC, V6_DST, 17)
    assert verify_transport_checksum(_ip(V6_SRC), _ip(V6_DST), IpProtocol.UDP, segment)


def test_flipping_one_payload_bit_is_detected() -> None:
    segment = bytearray(seal(make_tcp(payload=b"hello"), V4_SRC, V4_DST, 6))
    segment[-1] ^= 0x01
    assert not verify_transport_checksum(_ip(V4_SRC), _ip(V4_DST), IpProtocol.TCP, bytes(segment))


def test_pseudo_header_makes_the_checksum_depend_on_the_addresses() -> None:
    segment = seal(make_tcp(payload=b"hello"), V4_SRC, V4_DST, 6)
    assert not verify_transport_checksum(_ip(V4_SRC), _ip("192.168.1.2"), IpProtocol.TCP, segment)


def test_pseudo_header_makes_the_checksum_depend_on_the_protocol() -> None:
    datagram = seal(make_udp(payload=b"hello"), V4_SRC, V4_DST, 17)
    assert verify_transport_checksum(_ip(V4_SRC), _ip(V4_DST), IpProtocol.UDP, datagram)
    assert not verify_transport_checksum(_ip(V4_SRC), _ip(V4_DST), IpProtocol.TCP, datagram)