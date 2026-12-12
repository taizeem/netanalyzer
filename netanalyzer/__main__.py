import argparse
import sys
from datetime import datetime

from netanalyzer.capture import (
    CaptureError,
    capture_packets,
    list_interfaces,
    open_capture_socket,
)
from netanalyzer.hexdump import hexdump
from netanalyzer.arp import ArpError, parse_arp
from netanalyzer.ethernet import EtherType, MalformedFrameError, format_mac, parse_ethernet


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
    return parser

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
        try:
            summary += f"  {parse_arp(frame.payload).summary}"
        except ArpError as exc:
            summary += f"  [bad ARP: {exc}]"
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_interfaces:
        print("\n".join(list_interfaces()))
        return 0

    if args.count is not None and args.count < 1:
        parser.error("--count must be at least 1")

    try:
        sock = open_capture_socket(args.interface)
    except CaptureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    captured = 0
    print(f"Capturing on {args.interface or 'all interfaces'} (Ctrl+C to stop)")
    try:
        with sock:
            for packet in capture_packets(sock, args.count):
                captured += 1
                when = datetime.fromtimestamp(packet.timestamp).strftime("%H:%M:%S.%f")
                print(
                    f"{captured:>5}  {when}  {packet.interface:<10} "
                    f"{len(packet.data):>6} bytes  {summarize_frame(packet.data)}"
                )
                if args.hex:
                    for line in hexdump(packet.data[:HEX_DUMP_LIMIT]).splitlines():
                        print(f"        {line}")
    except KeyboardInterrupt:
        print()  # move past the "^C" the terminal echoed
    except CaptureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"Captured {captured} packets")
    return 0


if __name__ == "__main__":
    sys.exit(main())