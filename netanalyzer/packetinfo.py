"""A structured, filter-friendly view of one captured frame."""

import ipaddress
from dataclasses import dataclass, replace

from netanalyzer.arp import ArpError, parse_arp
from netanalyzer.ethernet import EtherType, MalformedFrameError, parse_ethernet
from netanalyzer.ipproto import IpProtocol
from netanalyzer.ipv4 import IPv4Error, parse_ipv4
from netanalyzer.ipv6 import IPv6Error, parse_ipv6
from netanalyzer.protocols import Identification, identify_tcp, identify_udp
from netanalyzer.tcp import TcpError, TcpFlags, parse_tcp
from netanalyzer.transport import IPAddress
from netanalyzer.udp import UdpError, parse_udp


@dataclass(frozen=True)
class PacketInfo:
    """Everything a filter may ask about. None means 'not present or not parseable'."""

    ethertype: int | None = None
    src_ip: IPAddress | None = None  # for ARP: the sender's IP
    dst_ip: IPAddress | None = None  # for ARP: the target's IP
    ip_protocol: int | None = None  # IPv4 Protocol / IPv6 Next Header
    is_fragment: bool = False
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: TcpFlags | None = None
    app_protocol: str | None = None  # lowercase, and only when verified by payload


def _verified_name(identification: Identification | None) -> str | None:
    """A port hint is a guess, so it never becomes an application protocol here."""
    if identification is None or not identification.verified:
        return None
    return identification.name.lower()


def _with_transport(info: PacketInfo, segment: bytes) -> PacketInfo:
    if info.is_fragment:  # only the first fragment has a transport header, and we don't reassemble
        return info
    if info.ip_protocol == IpProtocol.TCP:
        try:
            tcp = parse_tcp(segment)
        except TcpError:
            return info
        return replace(
            info,
            src_port=tcp.src_port,
            dst_port=tcp.dst_port,
            tcp_flags=tcp.flags,
            app_protocol=_verified_name(identify_tcp(tcp.src_port, tcp.dst_port, tcp.payload)),
        )
    if info.ip_protocol == IpProtocol.UDP:
        try:
            udp = parse_udp(segment)
        except UdpError:
            return info
        return replace(
            info,
            src_port=udp.src_port,
            dst_port=udp.dst_port,
            app_protocol=_verified_name(identify_udp(udp.src_port, udp.dst_port, udp.payload)),
        )
    return info


def _arp_info(payload: bytes) -> PacketInfo:
    try:
        arp = parse_arp(payload)
    except ArpError:
        return PacketInfo(ethertype=EtherType.ARP)
    return PacketInfo(ethertype=EtherType.ARP, src_ip=arp.sender_ip, dst_ip=arp.target_ip)


def _ipv4_info(payload: bytes) -> PacketInfo:
    try:
        packet = parse_ipv4(payload)
    except IPv4Error:
        return PacketInfo(ethertype=EtherType.IPV4)
    info = PacketInfo(
        ethertype=EtherType.IPV4,
        src_ip=packet.src,
        dst_ip=packet.dst,
        ip_protocol=packet.protocol,
        is_fragment=packet.is_fragment,
    )
    return _with_transport(info, packet.payload)


def _ipv6_info(payload: bytes) -> PacketInfo:
    try:
        packet = parse_ipv6(payload)
    except IPv6Error:
        return PacketInfo(ethertype=EtherType.IPV6)
    info = PacketInfo(
        ethertype=EtherType.IPV6,
        src_ip=packet.src,
        dst_ip=packet.dst,
        ip_protocol=packet.next_header,
    )
    return _with_transport(info, packet.payload)


def extract_info(data: bytes) -> PacketInfo:
    """Parse a frame into a PacketInfo. Never raises on malformed input:
    whatever could not be parsed is simply left as None."""
    try:
        frame = parse_ethernet(data)
    except MalformedFrameError:
        return PacketInfo()
    if frame.ethertype == EtherType.ARP:
        return _arp_info(frame.payload)
    if frame.ethertype == EtherType.IPV4:
        return _ipv4_info(frame.payload)
    if frame.ethertype == EtherType.IPV6:
        return _ipv6_info(frame.payload)
    return PacketInfo(ethertype=frame.ethertype)