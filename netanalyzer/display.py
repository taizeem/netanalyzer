"""Terminal presentation with Rich. This module only draws already-parsed data.

Network-derived text is always wrapped in rich.text.Text, never passed as a str:
a str would be parsed as Rich markup, so a packet containing "[bold]" or ":smile:"
would be interpreted instead of displayed.
"""

from datetime import datetime

from rich.console import Console
from rich.table import Table
from rich.text import Text

from netanalyzer.records import PacketRecord
from netanalyzer.statistics import Statistics


PacketRow = Text
ENDPOINT_WIDTH = 21
PROTOCOL_WIDTH = 8

_PROTOCOL_STYLES = {
    "TCP": "cyan",
    "UDP": "blue",
    "DNS": "green",
    "DHCP": "green",
    "HTTP": "green",
    "FTP": "green",
    "TLS": "magenta",
    "SSH": "magenta",
    "ICMP": "yellow",
    "ICMPv6": "yellow",
    "ARP": "yellow",
    "Malformed": "bold red",
}


def printable(text: str) -> str:
    """Replace control and other non-printable characters with '.'."""
    return "".join(ch if ch.isprintable() else "." for ch in text)


def format_time(timestamp: float) -> str:
    try:
        return datetime.fromtimestamp(timestamp).strftime("%H:%M:%S.%f")
    except (OverflowError, OSError, ValueError):  # NaN, huge or negative values from a hostile file
        return "??:??:??.??????"


def format_endpoint(address: str, port: int | None) -> str:
    if port is None:
        return address
    if ":" in address:  # IPv6 needs brackets so the port is unambiguous
        return f"[{address}]:{port}"
    return f"{address}:{port}"


def format_bytes(count: int) -> str:
    if count < 1024:
        return f"{count:,} bytes"
    units = ("KiB", "MiB", "GiB")
    value = count / 1024
    index = 0
    while value >= 1024 and index < len(units) - 1:
        value /= 1024
        index += 1
    return f"{value:.1f} {units[index]} ({count:,} bytes)"


class PacketPrinter:
    def __init__(self, console: Console | None = None) -> None:
        self.console = console if console is not None else Console()

    def emit(self, line: PacketRow) -> None:
        # soft_wrap: no word wrapping or cropping, so long Info text is never cut
        self.console.print(line, soft_wrap=True, highlight=False)

    def header(self) -> None:
        self.emit(
            Text(
                f"{'No.':>5}  {'Time':<15}  {'Source':<{ENDPOINT_WIDTH}}  "
                f"{'Destination':<{ENDPOINT_WIDTH}}  {'Proto':<{PROTOCOL_WIDTH}} {'Len':>6}  Info",
                style="bold",
            )
        )

    def render(self, record: PacketRecord) -> PacketRow:
        """Build a row without printing it, so building and printing can fail separately."""
        src = printable(format_endpoint(record.src, record.src_port))
        dst = printable(format_endpoint(record.dst, record.dst_port))
        protocol = printable(record.protocol)
        line = Text()
        line.append(f"{record.number:>5}  ")
        line.append(f"{format_time(record.timestamp)}  ", style="dim")
        line.append(f"{src:<{ENDPOINT_WIDTH}}  {dst:<{ENDPOINT_WIDTH}}  ")
        line.append(f"{protocol:<{PROTOCOL_WIDTH}}", style=_PROTOCOL_STYLES.get(protocol, ""))
        line.append(f" {record.length:>6}  ")
        line.append(printable(record.summary))
        return line

    def packet(self, record: PacketRecord) -> None:
        self.emit(self.render(record))


def _ranking(title: str, first_column: str, rows: list[tuple[str, int]], total: int) -> Table:
    table = Table(title=title)
    table.add_column(first_column)
    table.add_column("Packets", justify="right")
    table.add_column("Share", justify="right")
    for label, count in rows:
        table.add_row(
            Text(printable(label)), Text(f"{count:,}"), Text(f"{count * 100 / total:.1f}%")
        )
    return table


def print_statistics(stats: Statistics, console: Console, top: int = 5) -> None:
    summary = Table(title="Capture statistics", show_header=False)
    summary.add_row(Text("Total packets"), Text(f"{stats.total_packets:,}"))
    summary.add_row(Text("Total bytes"), Text(format_bytes(stats.total_bytes)))
    console.print(summary)
    if stats.total_packets == 0:
        return

    total = stats.total_packets
    console.print(_ranking("Packets per protocol", "Protocol", stats.by_protocol.most_common(), total))
    console.print(_ranking(f"Top {top} sources", "Address", stats.top_sources(top), total))
    console.print(_ranking(f"Top {top} destinations", "Address", stats.top_destinations(top), total))
    if stats.untracked_addresses:
        console.print(
            Text(
                f"{stats.untracked_addresses:,} address entries were not counted "
                f"(address table limit of {stats.max_tracked:,} reached)."
            ),
            highlight=False,
        )