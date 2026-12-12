"""Ethernet II frame parser."""

import struct
from dataclasses import dataclass
from enum import IntEnum

ETHERNET_HEADER_LEN = 14
MAX_8023_LENGTH = 1500  # values <= this in the type field are IEEE 802.3 lengths
BROADCAST_MAC = b"\xff" * 6

# "!" = network byte order, 6s = 6 raw bytes, H = unsigned 16-bit integer
_HEADER = struct.Struct("!6s6sH")
assert _HEADER.size == ETHERNET_HEADER_LEN


class EtherType(IntEnum):
    IPV4 = 0x0800
    ARP = 0x0806
    VLAN = 0x8100
    IPV6 = 0x86DD


_DISPLAY_NAMES: dict[int, str] = {
    EtherType.IPV4: "IPv4",
    EtherType.ARP: "ARP",
    EtherType.VLAN: "802.1Q VLAN",
    EtherType.IPV6: "IPv6",
}


class MalformedFrameError(ValueError):
    """The bytes cannot be a valid Ethernet frame."""


def format_mac(mac: bytes) -> str:
    """b'\\x00\\x11\\x22\\x33\\x44\\x55' -> '00:11:22:33:44:55'"""
    return mac.hex(":")


@dataclass(frozen=True)
class EthernetFrame:
    dst_mac: bytes
    src_mac: bytes
    ethertype: int  # or an 802.3 length if <= 1500; see ethertype_name
    payload: bytes

    @property
    def is_broadcast(self) -> bool:
        return self.dst_mac == BROADCAST_MAC

    @property
    def is_multicast(self) -> bool:
        """True for group addresses other than broadcast."""
        return bool(self.dst_mac[0] & 0x01) and not self.is_broadcast

    @property
    def ethertype_name(self) -> str:
        if self.ethertype <= MAX_8023_LENGTH:
            return "802.3 length"
        return _DISPLAY_NAMES.get(self.ethertype, f"0x{self.ethertype:04x}")


def parse_ethernet(data: bytes) -> EthernetFrame:
    """Parse the Ethernet II header; raise MalformedFrameError if truncated."""
    if len(data) < ETHERNET_HEADER_LEN:
        raise MalformedFrameError(
            f"frame too short: {len(data)} bytes, need at least {ETHERNET_HEADER_LEN}"
        )
    dst_mac, src_mac, ethertype = _HEADER.unpack_from(data, 0)
    return EthernetFrame(
        dst_mac=dst_mac,
        src_mac=src_mac,
        ethertype=ethertype,
        payload=data[ETHERNET_HEADER_LEN:],
    )