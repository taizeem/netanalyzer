import io
from datetime import datetime
from dataclasses import replace

from rich.console import Console

from netanalyzer.display import (
    PacketPrinter,
    format_bytes,
    format_endpoint,
    format_time,
    print_statistics,
    printable,
)
from netanalyzer.statistics import Statistics
from tests.test_statistics import make_record

MOMENT = datetime(2026, 1, 2, 3, 4, 5, 250000).timestamp()


def make_console(width: int = 120) -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(file=buffer, width=width, color_system=None, force_terminal=False), buffer


def test_format_time_uses_local_time_with_microseconds() -> None:
    assert format_time(MOMENT) == "03:04:05.250000"


def test_format_endpoint() -> None:
    assert format_endpoint("192.168.1.10", None) == "192.168.1.10"
    assert format_endpoint("192.168.1.10", 443) == "192.168.1.10:443"
    assert format_endpoint("2001:db8::1", 443) == "[2001:db8::1]:443"


def test_format_bytes() -> None:
    assert format_bytes(0) == "0 bytes"
    assert format_bytes(1023) == "1,023 bytes"
    assert format_bytes(1536) == "1.5 KiB (1,536 bytes)"
    assert format_bytes(5 * 1024**2) == "5.0 MiB (5,242,880 bytes)"


def test_printable_replaces_control_characters() -> None:
    assert printable("a\x1b[2Jb\x00") == "a.[2Jb."
    assert printable("tab\there") == "tab.here"
    assert printable("\u202eevil") == ".evil"  # right-to-left override


def test_header_names_every_column() -> None:
    console, buffer = make_console()
    PacketPrinter(console).header()
    for column in ("No.", "Time", "Source", "Destination", "Proto", "Len", "Info"):
        assert column in buffer.getvalue()


def test_row_contains_every_column() -> None:
    console, buffer = make_console()
    record = replace(
        make_record(src="192.168.1.10", dst="192.168.1.1", protocol="TCP", length=74,
                    number=7, summary="51514 -> 443 [SYN]"),
        timestamp=MOMENT, src_port=51514, dst_port=443,
    )
    record = type(record)(**{**record.__dict__, "timestamp": MOMENT, "src_port": 51514, "dst_port": 443})
    PacketPrinter(console).packet(record)
    out = buffer.getvalue()
    assert out.startswith("    7  03:04:05.250000  192.168.1.10:51514")
    assert "192.168.1.1:443" in out
    assert " TCP " in out and " 74  " in out
    assert out.rstrip().endswith("51514 -> 443 [SYN]")
    assert out.count("\n") == 1


def test_rich_markup_in_packet_data_is_shown_literally() -> None:
    console, buffer = make_console()
    PacketPrinter(console).packet(
        make_record(summary="[bold red]hi[/bold red] :smile: [link=http://x]y[/link]")
    )
    assert "[bold red]hi[/bold red] :smile: [link=http://x]y[/link]" in buffer.getvalue()


def test_escape_sequences_in_packet_data_never_reach_the_terminal() -> None:
    console, buffer = make_console()
    PacketPrinter(console).packet(make_record(summary="a\x1b[2Jb", src="1.2.3.4\x07"))
    assert "\x1b" not in buffer.getvalue() and "\x07" not in buffer.getvalue()


def test_long_summaries_are_not_wrapped_or_cropped() -> None:
    console, buffer = make_console(width=40)
    PacketPrinter(console).packet(make_record(summary="x" * 100))
    assert "x" * 100 in buffer.getvalue()
    assert buffer.getvalue().count("\n") == 1


def test_statistics_tables() -> None:
    stats = Statistics()
    stats.add(make_record(src="10.0.0.1", dst="10.0.0.9", protocol="TCP", length=1000))
    stats.add(make_record(src="10.0.0.1", dst="10.0.0.9", protocol="TCP", length=500))
    stats.add(make_record(src="10.0.0.2", dst="10.0.0.9", protocol="DNS", length=100))
    console, buffer = make_console()
    print_statistics(stats, console)
    out = buffer.getvalue()
    assert "Capture statistics" in out and "Total packets" in out
    assert "1.6 KiB (1,600 bytes)" in out
    assert "Packets per protocol" in out and "TCP" in out and "DNS" in out
    assert "66.7%" in out and "33.3%" in out
    assert "Top 5 sources" in out and "10.0.0.1" in out
    assert "Top 5 destinations" in out and "10.0.0.9" in out and "100.0%" in out


def test_empty_statistics_print_only_the_totals() -> None:
    console, buffer = make_console()
    print_statistics(Statistics(), console)
    out = buffer.getvalue()
    assert "Total packets" in out and "0" in out
    assert "Protocol" not in out


def test_statistics_report_skipped_addresses() -> None:
    stats = Statistics(max_tracked=1)
    stats.add(make_record(src="a"))
    stats.add(make_record(src="b"))
    console, buffer = make_console()
    print_statistics(stats, console)
    assert "1 address entries were not counted" in buffer.getvalue()