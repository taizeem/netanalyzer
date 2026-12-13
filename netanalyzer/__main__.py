import argparse
import sys
from datetime import datetime
import ipaddress

from netanalyzer.capture import (
    CaptureError,
    capture_packets,
    list_interfaces,
    open_capture_socket,
)
from netanalyzer.hexdump import hexdump
from netanalyzer.arp import ArpError, parse_arp
from netanalyzer.ethernet import EtherType, MalformedFrameError, format_mac, parse_ethernet

from netanalyzer.ipv4 import IPv4Error, parse_ipv4
from netanalyzer.ipv6 import IPv6Error, parse_ipv6

from netanalyzer.ipproto import IpProtocol
from netanalyzer.tcp import TcpError, TcpFlags, parse_tcp, parse_tcp_options
from netanalyzer.transport import IPAddress, verify_transport_checksum
from netanalyzer.udp import UdpError, parse_udp

from netanalyzer.protocols import identify_icmp, identify_tcp, identify_udp

from netanalyzer.filters import FilterError, compile_filter
from netanalyzer.packetinfo import extract_info

HEX_DUMP_LIMIT = 128  # bytes shown per packet with --hex, to avoid flooding the terminal


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netanalyzer",
        description="Capture raw packets. Only monitor networks you own or are authorized to monitor.",
    )
    parser.add_argument("-i", "--interface", help="interface to capture on (default: all)")
    parser.add_argument("-c", "--count", type=int, help="stop after this many packets")
    parser.add_argument("--hex", action="store_true", help="print a hex dump of each packet")
    parser.add_argument(
        "--list-interfaces", action="store_true", help="list interfaces and exit"
    )
    parser.add_argument(
        "-f", "--filter", metavar="EXPR",
        help='show only matching packets, e.g. "tcp and dport=443" (see README)',
    )
    return parser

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

def _summarize_ipv4(payload: bytes) -> str:
    try:
        packet = parse_ipv4(payload)
    except IPv4Error as exc:
        return f"[bad IPv4: {exc}]"
    text = f"{packet.src} -> {packet.dst}  {packet.protocol_name}  ttl={packet.ttl}"
    if packet.is_fragment:
        # Only the offset-0 fragment holds a transport header, and its length
        # fields describe the whole datagram, so we do not decode fragments.
        text += (
            f"  fragment(id={packet.identification}, "
            f"offset={packet.fragment_offset}, more={packet.more_fragments})"
        )
    else:
        detail = _summarize_transport(packet.protocol, packet.payload, packet.src, packet.dst)
        if detail:
            text += f"  {detail}"
    if not packet.checksum_ok:
        text += "  [bad checksum]"
    return text


def _summarize_ipv6(payload: bytes) -> str:
    try:
        packet = parse_ipv6(payload)
    except IPv6Error as exc:
        return f"[bad IPv6: {exc}]"
    text = f"{packet.src} -> {packet.dst}  {packet.next_header_name}  hlim={packet.hop_limit}"
    detail = _summarize_transport(packet.next_header, packet.payload, packet.src, packet.dst)
    if detail:
        text += f"  {detail}"
    return text


def summarize_frame(data: bytes) -> str:
    """One-line summary of a frame; never raises on malformed input."""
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


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_interfaces:
        print("\n".join(list_interfaces()))
        return 0

    if args.count is not None and args.count < 1:
        parser.error("--count must be at least 1")

    # Compile the filter before opening the socket, so a typo is reported
    # immediately and does not need root.
    packet_filter = None
    if args.filter is not None:
        try:
            packet_filter = compile_filter(args.filter)
        except FilterError as exc:
            parser.error(f"invalid filter: {exc}")

    try:
        sock = open_capture_socket(args.interface)
    except CaptureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    seen = 0  # every packet received; also the number column, so filtering leaves gaps
    shown = 0  # packets that matched the filter (all of them when there is no filter)
    print(f"Capturing on {args.interface or 'all interfaces'} (Ctrl+C to stop)")
    try:
        with sock:
            for packet in capture_packets(sock):
                seen += 1
                if packet_filter is not None and not packet_filter(extract_info(packet.data)):
                    continue
                shown += 1
                when = datetime.fromtimestamp(packet.timestamp).strftime("%H:%M:%S.%f")
                print(
                    f"{seen:>5}  {when}  {packet.interface:<10} "
                    f"{len(packet.data):>6} bytes  {summarize_frame(packet.data)}"
                )
                if args.hex:
                    for line in hexdump(packet.data[:HEX_DUMP_LIMIT]).splitlines():
                        print(f"        {line}")
                if args.count is not None and shown >= args.count:
                    break
    except KeyboardInterrupt:
        print()  # move past the "^C" the terminal echoed
    except CaptureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if packet_filter is None:
        print(f"Captured {seen} packets")
    else:
        print(f"Captured {seen} packets, {shown} matched the filter")
    return 0


if __name__ == "__main__":
    sys.exit(main())