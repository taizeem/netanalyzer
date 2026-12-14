import argparse
import sys

from netanalyzer.capture import (
    CaptureError,
    capture_packets,
    list_interfaces,
    open_capture_socket,
)
from netanalyzer.display import PacketPrinter, print_statistics
from netanalyzer.filters import FilterError, compile_filter
from netanalyzer.hexdump import hexdump
from netanalyzer.packetinfo import extract_info
from netanalyzer.records import build_record
from netanalyzer.statistics import Statistics
from netanalyzer.summary import summarize_frame

HEX_DUMP_LIMIT = 128  # bytes shown per packet with --hex, to avoid flooding the terminal


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netanalyzer",
        description="Capture raw packets. Only monitor networks you own or are authorized to monitor.",
    )
    parser.add_argument("-i", "--interface", help="interface to capture on (default: all)")
    parser.add_argument(
        "-c", "--count", type=int, help="stop after this many packets that match the filter"
    )
    parser.add_argument(
        "-f", "--filter", metavar="EXPR",
        help='show only matching packets, e.g. "tcp and dport=443" (see README)',
    )
    parser.add_argument(
        "--stats", action="store_true", help="print statistics when the capture ends"
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="also print the link-layer summary (interface, MAC addresses, EtherType)",
    )
    parser.add_argument("--hex", action="store_true", help="print a hex dump of each packet")
    parser.add_argument(
        "--list-interfaces", action="store_true", help="list interfaces and exit"
    )
    return parser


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

    printer = PacketPrinter()
    stats = Statistics()
    seen = 0  # every packet received; also the number column, so filtering leaves gaps
    shown = 0  # packets that matched the filter (all of them when there is no filter)
    print(f"Capturing on {args.interface or 'all interfaces'} (Ctrl+C to stop)")
    printer.header()
    try:
        with sock:
            for packet in capture_packets(sock):
                seen += 1
                info = extract_info(packet.data)  # parsed once, used by filter and record
                if packet_filter is not None and not packet_filter(info):
                    continue
                shown += 1
                record = build_record(seen, packet.timestamp, packet.data, info)
                printer.packet(record)
                if args.stats:
                    stats.add(record)
                if args.verbose:
                    print(f"        {packet.interface}: {summarize_frame(packet.data)}")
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
    if args.stats:
        print_statistics(stats, printer.console)
    return 0


if __name__ == "__main__":
    sys.exit(main())