"""Checksum verification shared by TCP and UDP (pseudo-header scheme)."""

import ipaddress
import struct

from netanalyzer.ipv4 import internet_checksum

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def pseudo_header(src: IPAddress, dst: IPAddress, protocol: int, length: int) -> bytes:
    """Build the checksum pseudo-header. It is never transmitted."""
    if isinstance(src, ipaddress.IPv4Address):
        # addresses, one zero byte, protocol, 16-bit length  (12 bytes)
        return src.packed + dst.packed + struct.pack("!xBH", protocol, length)
    # addresses, 32-bit length, three zero bytes, next header  (40 bytes)
    return src.packed + dst.packed + struct.pack("!I3xB", length, protocol)


def verify_transport_checksum(
    src: IPAddress, dst: IPAddress, protocol: int, segment: bytes
) -> bool:
    """True if the TCP/UDP checksum inside segment is correct."""
    header = pseudo_header(src, dst, protocol, len(segment))
    return internet_checksum(header + segment) == 0