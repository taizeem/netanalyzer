"""ARP parser (Ethernet / IPv4 only)."""

import ipaddress
import struct
from dataclasses import dataclass

from netanalyzer.ethernet import format_mac

ARP_PACKET_LEN = 28
HTYPE_ETHERNET = 1
PTYPE_IPV4 = 0x0800
OP_REQUEST = 1
OP_REPLY = 2

# Fixed 8-byte header: hardware type, protocol type, hlen, plen, opcode
_HEADER = struct.Struct("!HHBBH")
# Full Ethernet/IPv4 packet: header + sender MAC/IP + target MAC/IP
_PACKET = struct.Struct("!HHBBH6s4s6s4s")
assert _HEADER.size == 8 and _PACKET.size == ARP_PACKET_LEN


class ArpError(ValueError):
    """The bytes are not a valid ARP packet."""


class UnsupportedArpError(ArpError):
    """Valid-looking ARP, but not Ethernet/IPv4, which we do not decode."""


@dataclass(frozen=True)
class ArpPacket:
    opcode: int
    sender_mac: bytes
    sender_ip: ipaddress.IPv4Address
    target_mac: bytes
    target_ip: ipaddress.IPv4Address

    @property
    def opcode_name(self) -> str:
        names = {OP_REQUEST: "request", OP_REPLY: "reply"}
        return names.get(self.opcode, f"opcode {self.opcode}")

    @property
    def is_probe(self) -> bool:
        return self.sender_ip == ipaddress.IPv4Address("0.0.0.0")

    @property
    def is_gratuitous(self) -> bool:
        return self.sender_ip == self.target_ip

    @property
    def summary(self) -> str:
        if self.opcode == OP_REQUEST:
            if self.is_probe:
                return f"probe: is {self.target_ip} in use?"
            if self.is_gratuitous:
                return f"gratuitous: {self.sender_ip} is at {format_mac(self.sender_mac)}"
            return f"who has {self.target_ip}? tell {self.sender_ip}"
        if self.opcode == OP_REPLY:
            return f"{self.sender_ip} is at {format_mac(self.sender_mac)}"
        return f"{self.opcode_name} from {self.sender_ip}"


def parse_arp(data: bytes) -> ArpPacket:
    """Parse an Ethernet/IPv4 ARP packet from the start of data.

    Bytes after the first 28 (Ethernet padding) are ignored.
    """
    if len(data) < _HEADER.size:
        raise ArpError(f"ARP too short: {len(data)} bytes, need at least {_HEADER.size}")

    htype, ptype, hlen, plen, _opcode = _HEADER.unpack_from(data, 0)
    if (htype, ptype, hlen, plen) != (HTYPE_ETHERNET, PTYPE_IPV4, 6, 4):
        raise UnsupportedArpError(
            f"unsupported ARP: htype={htype} ptype=0x{ptype:04x} hlen={hlen} plen={plen}"
        )

    if len(data) < ARP_PACKET_LEN:
        raise ArpError(f"ARP truncated: {len(data)} bytes, need {ARP_PACKET_LEN}")

    _, _, _, _, opcode, sender_mac, sender_ip, target_mac, target_ip = _PACKET.unpack_from(data, 0)
    return ArpPacket(
        opcode=opcode,
        sender_mac=sender_mac,
        sender_ip=ipaddress.IPv4Address(sender_ip),
        target_mac=target_mac,
        target_ip=ipaddress.IPv4Address(target_ip),
    )