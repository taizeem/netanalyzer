"""One captured frame as a flat record, ready for display and statistics."""

from dataclasses import dataclass

from netanalyzer.ethernet import (
    MAX_8023_LENGTH,
    EtherType,
    MalformedFrameError,
    format_mac,
    parse_ethernet,
)
from netanalyzer.ipproto import protocol_name
from netanalyzer.packetinfo import PacketInfo, extract_info
from netanalyzer.summary import frame_info


@dataclass(frozen=True)
class PacketRecord:
    number: int  # capture index (gaps appear when a filter hides packets)
    timestamp: float
    length: int  # frame length in bytes, as delivered by the socket
    src: str  # IP address, or MAC address when the frame has no IP layer
    dst: str
    protocol: str  # highest layer we could verify
    src_port: int | None
    dst_port: int | None
    summary: str  # protocol-specific detail for the Info column


def classify(info: PacketInfo) -> str:
    """Name the highest protocol layer that the bytes prove (never a port guess)."""
    if info.app_protocol is not None:
        return info.app_protocol.upper()
    if info.ip_protocol is not None:
        return protocol_name(info.ip_protocol)
    if info.ethertype is None:
        return "Malformed"
    if info.ethertype == EtherType.ARP:
        return "ARP"
    if info.ethertype == EtherType.IPV4:
        return "IPv4"
    if info.ethertype == EtherType.IPV6:
        return "IPv6"
    if info.ethertype <= MAX_8023_LENGTH:
        return "802.3"
    return f"0x{info.ethertype:04x}"


def _addresses(info: PacketInfo, data: bytes) -> tuple[str, str]:
    """IP addresses when present, otherwise MAC addresses, otherwise '-'."""
    if info.src_ip is not None and info.dst_ip is not None:
        return str(info.src_ip), str(info.dst_ip)
    try:
        frame = parse_ethernet(data)
    except MalformedFrameError:
        return "-", "-"
    return format_mac(frame.src_mac), format_mac(frame.dst_mac)


def build_record(
    number: int, timestamp: float, data: bytes, info: PacketInfo | None = None
) -> PacketRecord:
    """Build a record from raw frame bytes. Never raises on malformed input.

    Pass an already computed PacketInfo (for example the one used for filtering)
    to avoid extracting it twice.
    """
    if info is None:
        info = extract_info(data)
    src, dst = _addresses(info, data)
    return PacketRecord(
        number=number,
        timestamp=timestamp,
        length=len(data),
        src=src,
        dst=dst,
        protocol=classify(info),
        src_port=info.src_port,
        dst_port=info.dst_port,
        summary=frame_info(data),
    )