"""IPv4 packet parser."""

import ipaddress
import struct
from dataclasses import dataclass

from netanalyzer.ipproto import protocol_name

IPV4_MIN_HEADER_LEN = 20

# version/IHL byte, DSCP/ECN byte, total length, identification,
# flags/fragment offset, TTL, protocol, checksum, source, destination
_HEADER = struct.Struct("!BBHHHBBH4s4s")
assert _HEADER.size == IPV4_MIN_HEADER_LEN


class IPv4Error(ValueError):
    """The bytes are not a valid IPv4 packet."""


def internet_checksum(data: bytes) -> int:
    """16-bit ones' complement checksum (RFC 1071).

    Over a header whose checksum field is zeroed this gives the value to store.
    Over a complete, valid header it gives 0.
    """
    if len(data) % 2:
        data += b"\x00"  # odd length: pad with a zero byte
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:  # fold carries back into the low 16 bits
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


@dataclass(frozen=True)
class IPv4Packet:
    ihl: int  # header length in 32-bit words
    dscp: int
    ecn: int
    total_length: int
    identification: int
    flags: int  # 3 bits: 0b100 reserved, 0b010 DF, 0b001 MF
    fragment_offset: int  # in BYTES (the wire value times 8)
    ttl: int
    protocol: int
    checksum: int
    checksum_ok: bool
    src: ipaddress.IPv4Address
    dst: ipaddress.IPv4Address
    options: bytes
    payload: bytes

    @property
    def header_len(self) -> int:
        return self.ihl * 4

    @property
    def dont_fragment(self) -> bool:
        return bool(self.flags & 0b010)

    @property
    def more_fragments(self) -> bool:
        return bool(self.flags & 0b001)

    @property
    def is_fragment(self) -> bool:
        """True if this is any piece of a fragmented datagram.

        Only the fragment with offset 0 contains the transport header.
        """
        return self.more_fragments or self.fragment_offset > 0

    @property
    def protocol_name(self) -> str:
        return protocol_name(self.protocol)


def parse_ipv4(data: bytes) -> IPv4Packet:
    """Parse an IPv4 packet. Raises IPv4Error on anything malformed.

    The payload is cut to total_length, which removes Ethernet padding.
    """
    if len(data) < IPV4_MIN_HEADER_LEN:
        raise IPv4Error(f"too short: {len(data)} bytes, need at least {IPV4_MIN_HEADER_LEN}")

    (version_ihl, tos, total_length, identification, flags_frag,
     ttl, protocol, checksum, src, dst) = _HEADER.unpack_from(data, 0)

    version = version_ihl >> 4  # high nibble
    ihl = version_ihl & 0x0F  # low nibble
    if version != 4:
        raise IPv4Error(f"not IPv4: version field is {version}")
    if ihl < 5:
        raise IPv4Error(f"invalid header length: IHL={ihl} (minimum is 5)")

    header_len = ihl * 4  # safe now: 20..60
    if len(data) < header_len:
        raise IPv4Error(f"header truncated: IHL says {header_len} bytes, have {len(data)}")
    if total_length < header_len:
        raise IPv4Error(f"total length {total_length} is smaller than header length {header_len}")
    if total_length > len(data):
        raise IPv4Error(f"packet truncated: total length {total_length}, have {len(data)} bytes")

    return IPv4Packet(
        ihl=ihl,
        dscp=tos >> 2,
        ecn=tos & 0b11,
        total_length=total_length,
        identification=identification,
        flags=flags_frag >> 13,
        fragment_offset=(flags_frag & 0x1FFF) * 8,
        ttl=ttl,
        protocol=protocol,
        checksum=checksum,
        checksum_ok=internet_checksum(data[:header_len]) == 0,
        src=ipaddress.IPv4Address(src),
        dst=ipaddress.IPv4Address(dst),
        options=data[IPV4_MIN_HEADER_LEN:header_len],
        payload=data[header_len:total_length],
    )