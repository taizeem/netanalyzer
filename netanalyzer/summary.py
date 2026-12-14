"""One-line, human-readable summaries of captured frames."""

import ipaddress

from netanalyzer.arp import ArpError, parse_arp
from netanalyzer.ethernet import EtherType, MalformedFrameError, format_mac, parse_ethernet
from netanalyzer.ipproto import IpProtocol
from netanalyzer.ipv4 import IPv4Error, IPv4Packet, parse_ipv4
from netanalyzer.ipv6 import IPv6Error, parse_ipv6
from netanalyzer.protocols import identify_icmp, identify_tcp, identify_udp
from netanalyzer.tcp import TcpError, TcpFlags, parse_tcp, parse_tcp_options
from netanalyzer.transport import IPAddress, verify_transport_checksum
from netanalyzer.udp import UdpError, parse_udp


def _summarize_arp(payload: bytes) -> str:
    try:
        return parse_arp(payload).summary
    except ArpError as exc:
        return f"[bad ARP: {exc}]"


def _describe_tcp(src: IPAddress, dst: IPAddress, segment: bytes) -> str:
    try:
        tcp = parse_tcp(segment)
    except TcpError as exc:
        return f"[bad TCP: {exc}]"
    text = (
        f"{tcp.src_port} -> {tcp.dst_port} [{tcp.flag_string}] "
        f"seq={tcp.seq} ack={tcp.ack} win={tcp.window} len={len(tcp.payload)}"
    )
    if tcp.flags & TcpFlags.SYN:
        try:
            options = parse_tcp_options(tcp.options)
        except TcpError as exc:
            text += f" [bad options: {exc}]"
        else:
            if options:
                text += " opts=[" + ",".join(str(option) for option in options) + "]"
    identification = identify_tcp(tcp.src_port, tcp.dst_port, tcp.payload)
    if identification is not None:
        text += f"  => {identification.label}"
    if not verify_transport_checksum(src, dst, IpProtocol.TCP, segment):
        text += " [bad tcp checksum]"
    return text


def _describe_udp(src: IPAddress, dst: IPAddress, segment: bytes) -> str:
    try:
        udp = parse_udp(segment)
    except UdpError as exc:
        return f"[bad UDP: {exc}]"
    text = f"{udp.src_port} -> {udp.dst_port} len={len(udp.payload)}"
    identification = identify_udp(udp.src_port, udp.dst_port, udp.payload)
    if identification is not None:
        text += f"  => {identification.label}"
    unchecked = udp.checksum == 0 and isinstance(src, ipaddress.IPv4Address)
    if not unchecked and not verify_transport_checksum(
        src, dst, IpProtocol.UDP, segment[: udp.length]
    ):
        text += " [bad udp checksum]"
    return text


def _summarize_transport(protocol: int, segment: bytes, src: IPAddress, dst: IPAddress) -> str:
    if protocol == IpProtocol.TCP:
        return _describe_tcp(src, dst, segment)
    if protocol == IpProtocol.UDP:
        return _describe_udp(src, dst, segment)
    if protocol == IpProtocol.ICMP:
        return identify_icmp(segment).detail
    if protocol == IpProtocol.ICMPV6:
        return identify_icmp(segment, ipv6=True).detail
    return ""


def _ipv4_tail(packet: IPv4Packet) -> str:
    """Everything worth saying about an IPv4 packet after its addresses."""
    parts: list[str] = []
    if packet.is_fragment:
        # Only the offset-0 fragment holds a transport header, and its length
        # fields describe the whole datagram, so we do not decode fragments.
        parts.append(
            f"fragment(id={packet.identification}, "
            f"offset={packet.fragment_offset}, more={packet.more_fragments})"
        )
    else:
        detail = _summarize_transport(packet.protocol, packet.payload, packet.src, packet.dst)
        if detail:
            parts.append(detail)
    if not packet.checksum_ok:
        parts.append("[bad checksum]")
    return "  ".join(parts)


def _summarize_ipv4(payload: bytes) -> str:
    try:
        packet = parse_ipv4(payload)
    except IPv4Error as exc:
        return f"[bad IPv4: {exc}]"
    head = f"{packet.src} -> {packet.dst}  {packet.protocol_name}  ttl={packet.ttl}"
    tail = _ipv4_tail(packet)
    return f"{head}  {tail}" if tail else head


def _summarize_ipv6(payload: bytes) -> str:
    try:
        packet = parse_ipv6(payload)
    except IPv6Error as exc:
        return f"[bad IPv6: {exc}]"
    head = f"{packet.src} -> {packet.dst}  {packet.next_header_name}  hlim={packet.hop_limit}"
    tail = _summarize_transport(packet.next_header, packet.payload, packet.src, packet.dst)
    return f"{head}  {tail}" if tail else head


def summarize_frame(data: bytes) -> str:
    """One-line summary of a frame, MAC addresses included; never raises."""
    try:
        frame = parse_ethernet(data)
    except MalformedFrameError as exc:
        return f"[malformed: {exc}]"

    summary = (
        f"{format_mac(frame.src_mac)} -> {format_mac(frame.dst_mac)}  "
        f"{frame.ethertype_name}"
    )
    if frame.ethertype == EtherType.ARP:
        summary += f"  {_summarize_arp(frame.payload)}"
    elif frame.ethertype == EtherType.IPV4:
        summary += f"  {_summarize_ipv4(frame.payload)}"
    elif frame.ethertype == EtherType.IPV6:
        summary += f"  {_summarize_ipv6(frame.payload)}"
    return summary



def _ipv4_info(payload: bytes) -> str:
    try:
        packet = parse_ipv4(payload)
    except IPv4Error as exc:
        return f"[bad IPv4: {exc}]"
    return _ipv4_tail(packet) or f"ttl={packet.ttl}"


def _ipv6_info(payload: bytes) -> str:
    try:
        packet = parse_ipv6(payload)
    except IPv6Error as exc:
        return f"[bad IPv6: {exc}]"
    detail = _summarize_transport(packet.next_header, packet.payload, packet.src, packet.dst)
    return detail or f"hlim={packet.hop_limit}"


def frame_info(data: bytes) -> str:
    """The 'Info' column: protocol details without repeating addresses; never raises."""
    try:
        frame = parse_ethernet(data)
    except MalformedFrameError as exc:
        return f"[malformed: {exc}]"
    if frame.ethertype == EtherType.ARP:
        return _summarize_arp(frame.payload)
    if frame.ethertype == EtherType.IPV4:
        return _ipv4_info(frame.payload)
    if frame.ethertype == EtherType.IPV6:
        return _ipv6_info(frame.payload)
    return ""