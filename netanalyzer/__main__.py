import argparse
import os
import sys
from contextlib import ExitStack
from typing import Any

from netanalyzer.capture import (
    ETHERNET_LIKE_TYPES,
    CapturedPacket,
    CaptureError,
    capture_packets,
    interface_link_type,
    kernel_drops,
    list_interfaces,
    open_capture_socket,
)
from netanalyzer.display import PacketPrinter, PacketRow, print_statistics
from netanalyzer.filters import FilterError, Predicate, compile_filter
from netanalyzer.hexdump import hexdump
from netanalyzer.packetinfo import extract_info
from netanalyzer.pcap import PcapError, PcapTruncatedError, create_pcap, open_pcap
from netanalyzer.records import PacketRecord, build_record
from netanalyzer.signals import sigterm_as_interrupt
from netanalyzer.statistics import Statistics
from netanalyzer.summary import summarize_frame

HEX_DUMP_LIMIT = 128  # bytes shown per packet with --hex, to avoid flooding the terminal
MAX_ERROR_REPORTS = 5  # internal errors shown in detail; later ones are only counted
HEX_ON_ERROR = 64  # bytes of the failing packet included in an error report


class AnalysisError(Exception):
    """An unexpected exception while analyzing one packet (a bug, not bad input)."""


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
        "-w", "--write", metavar="FILE",
        help="save the packets that match the filter to a new pcap file (never overwrites)",
    )
    parser.add_argument(
        "-r", "--read", metavar="FILE",
        help="analyze a saved pcap file instead of capturing (no root needed)",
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


def analyze(
    number: int,
    packet: CapturedPacket,
    packet_filter: Predicate | None,
    verbose: bool,
    printer: PacketPrinter,
) -> tuple[PacketRecord, PacketRow, str] | None:
    """Parse and render one packet. Returns None if the filter hides it.

    This is the last-resort guard: the parsers are written never to raise on bad
    input, so anything that escapes is a bug. It is contained to this one packet
    and reported by the caller. Printing is deliberately NOT done here, because an
    OSError while printing (a closed pipe) must not be mistaken for a parser bug.
    """
    try:
        info = extract_info(packet.data)  # parsed once, used by filter and record
        if packet_filter is not None and not packet_filter(info):
            return None
        record = build_record(number, packet.timestamp, packet.data, info)
        row = printer.render(record)
        link_line = ""
        if verbose:
            link_line = f"{packet.interface}: {summarize_frame(packet.data)}"
        return record, row, link_line
    except Exception as exc:  # noqa: BLE001 - deliberate last-resort guard
        raise AnalysisError(f"{type(exc).__name__}: {exc}") from exc


def _report_failure(count: int, number: int, data: bytes, error: AnalysisError) -> None:
    if count <= MAX_ERROR_REPORTS:
        print(
            f"internal error on packet {number}: {error} "
            f"(first bytes: {data[:HEX_ON_ERROR].hex()})",
            file=sys.stderr,
        )
    elif count == MAX_ERROR_REPORTS + 1:
        print("further internal errors will be counted but not shown", file=sys.stderr)


def _collect_drops(sock: Any, sink: list[int]) -> None:
    dropped = kernel_drops(sock)
    if dropped:
        sink.append(dropped)


def _warn_if_not_ethernet(interface: str | None) -> None:
    if interface is None:
        return
    link_type = interface_link_type(interface)
    if link_type is not None and link_type not in ETHERNET_LIKE_TYPES:
        print(
            f"warning: {interface} is not an Ethernet interface (link type {link_type}); "
            "packets may be decoded incorrectly",
            file=sys.stderr,
        )


def _silence_stdout() -> None:
    """After a broken pipe, send stdout to /dev/null so interpreter shutdown stays quiet."""
    try:
        fd = sys.stdout.fileno()
    except (OSError, ValueError, AttributeError):
        return
    devnull = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull, fd)
    finally:
        os.close(devnull)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_interfaces:
        print("\n".join(list_interfaces()))
        return 0

    if args.count is not None and args.count < 1:
        parser.error("--count must be at least 1")
    if args.read is not None and args.interface is not None:
        parser.error("--read cannot be combined with --interface")

    # Compile the filter before opening anything, so a typo is reported
    # immediately and does not need root.
    packet_filter = None
    if args.filter is not None:
        try:
            packet_filter = compile_filter(args.filter)
        except FilterError as exc:
            parser.error(f"invalid filter: {exc}")

    reading = args.read is not None
    printer = PacketPrinter()
    stats = Statistics()
    seen = 0  # every packet received; also the number column, so filtering leaves gaps
    shown = 0  # packets that matched the filter (all of them when there is no filter)
    failures = 0  # packets whose analysis hit an internal error
    dropped: list[int] = []  # filled when a live capture ends, before the socket closes
    try:
        # ExitStack closes however many resources we opened, in reverse order, even if an
        # exception occurs. SIGTERM is treated like Ctrl+C for the whole block.
        with sigterm_as_interrupt(), ExitStack() as stack:
            if reading:
                packets = iter(stack.enter_context(open_pcap(args.read)))
                banner = f"Reading {args.read}"
            else:
                sock = stack.enter_context(open_capture_socket(args.interface))
                # Registered after the socket, so it runs BEFORE the socket is closed.
                stack.callback(_collect_drops, sock, dropped)
                _warn_if_not_ethernet(args.interface)
                packets = capture_packets(sock)
                banner = f"Capturing on {args.interface or 'all interfaces'} (Ctrl+C to stop)"
            writer = stack.enter_context(create_pcap(args.write)) if args.write else None

            print(banner)
            printer.header()
            for packet in packets:
                seen += 1
                try:
                    result = analyze(seen, packet, packet_filter, args.verbose, printer)
                except AnalysisError as exc:
                    failures += 1
                    _report_failure(failures, seen, packet.data, exc)
                    continue
                if result is None:
                    continue
                record, row, link_line = result
                shown += 1
                if writer is not None:
                    writer.write(packet.timestamp, packet.data)
                printer.emit(row)
                if args.stats:
                    stats.add(record)
                if link_line:
                    print(f"        {link_line}")
                if args.hex:
                    for line in hexdump(packet.data[:HEX_DUMP_LIMIT]).splitlines():
                        print(f"        {line}")
                if args.count is not None and shown >= args.count:
                    break
    except KeyboardInterrupt:
        print()  # move past the "^C" the terminal echoed
    except PcapTruncatedError as exc:
        # An interrupted capture leaves a truncated file: keep what we read.
        print(f"warning: {exc}", file=sys.stderr)
    except BrokenPipeError:
        # The reader of our output went away (`| head`). Not an error on our side.
        _silence_stdout()
        return 0
    except (CaptureError, PcapError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    verb = "Read" if reading else "Captured"
    if packet_filter is None:
        print(f"{verb} {seen} packets")
    else:
        print(f"{verb} {seen} packets, {shown} matched the filter")
    if args.write:
        print(f"Saved {shown} packets to {args.write}")
    if args.stats:
        print_statistics(stats, printer.console)
    if failures:
        print(
            f"warning: {failures} packets could not be analyzed because of internal errors "
            "(this is a bug in netanalyzer)",
            file=sys.stderr,
        )
    if dropped:
        print(
            f"warning: the kernel dropped {dropped[0]:,} packets because the analyzer could not "
            "keep up; narrow the --filter or redirect the output to a file",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())