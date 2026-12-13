"""UDP datagram parser."""

import struct
from dataclasses import dataclass

UDP_HEADER_LEN = 8

# src port, dst port, length (header + data), checksum
_HEADER = struct.Struct("!HHHH")
assert _HEADER.size == UDP_HEADER_LEN


class UdpError(ValueError):
    """The bytes are not a valid UDP datagram."""


@dataclass(frozen=True)
class UdpDatagram:
    src_port: int
    dst_port: int
    length: int  # header + payload, as claimed by the sender
    checksum: int
    payload: bytes


def parse_udp(data: bytes) -> UdpDatagram:
    """Parse a UDP datagram. Raises UdpError on anything malformed.

    The payload is cut to the UDP length field, which drops trailing padding.
    """
    if len(data) < UDP_HEADER_LEN:
        raise UdpError(f"too short: {len(data)} bytes, need at least {UDP_HEADER_LEN}")

    src_port, dst_port, length, checksum = _HEADER.unpack_from(data, 0)
    if length < UDP_HEADER_LEN:
        raise UdpError(f"length field {length} is smaller than the {UDP_HEADER_LEN}-byte header")
    if length > len(data):
        raise UdpError(f"datagram truncated: length field {length}, have {len(data)} bytes")

    return UdpDatagram(
        src_port=src_port,
        dst_port=dst_port,
        length=length,
        checksum=checksum,
        payload=data[UDP_HEADER_LEN:length],
    )