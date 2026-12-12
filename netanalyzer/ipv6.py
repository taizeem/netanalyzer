"""IPv6 packet parser (fixed header only; extension headers are not walked)."""

import ipaddress
import struct
from dataclasses import dataclass

from netanalyzer.ipproto import protocol_name

IPV6_HEADER_LEN = 40

# version/traffic class/flow label (32 bits), payload length, next header,
# hop limit, source (16 bytes), destination (16 bytes)
_HEADER = struct.Struct("!IHBB16s16s")
assert _HEADER.size == IPV6_HEADER_LEN


class IPv6Error(ValueError):
    """The bytes are not a valid IPv6 packet."""


@dataclass(frozen=True)
class IPv6Packet:
    traffic_class: int
    flow_label: int
    payload_length: int
    next_header: int
    hop_limit: int
    src: ipaddress.IPv6Address
    dst: ipaddress.IPv6Address
    payload: bytes

    @property
    def next_header_name(self) -> str:
        return protocol_name(self.next_header)


def parse_ipv6(data: bytes) -> IPv6Packet:
    """Parse the fixed IPv6 header. Raises IPv6Error on anything malformed."""
    if len(data) < IPV6_HEADER_LEN:
        raise IPv6Error(f"too short: {len(data)} bytes, need at least {IPV6_HEADER_LEN}")

    first_word, payload_length, next_header, hop_limit, src, dst = _HEADER.unpack_from(data, 0)

    version = first_word >> 28
    if version != 6:
        raise IPv6Error(f"not IPv6: version field is {version}")

    available = len(data) - IPV6_HEADER_LEN
    if payload_length > available:
        raise IPv6Error(f"packet truncated: payload length {payload_length}, have {available} bytes")

    return IPv6Packet(
        traffic_class=(first_word >> 20) & 0xFF,
        flow_label=first_word & 0xFFFFF,
        payload_length=payload_length,
        next_header=next_header,
        hop_limit=hop_limit,
        src=ipaddress.IPv6Address(src),
        dst=ipaddress.IPv6Address(dst),
        payload=data[IPV6_HEADER_LEN : IPV6_HEADER_LEN + payload_length],
    )