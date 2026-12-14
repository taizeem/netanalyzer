"""Whole-pipeline robustness: no frame, however hostile, may crash the analyzer."""

import io
import random
from pathlib import Path

import pytest
from rich.console import Console

from netanalyzer.__main__ import main
from netanalyzer.display import PacketPrinter
from netanalyzer.filters import compile_filter
from netanalyzer.packetinfo import PacketInfo, extract_info
from netanalyzer.pcap import create_pcap
from netanalyzer.records import PacketRecord, build_record
from netanalyzer.summary import frame_info, summarize_frame
from tests.frames import arp_frame, eth, icmp_frame, tcp6_frame, tcp_frame, udp_frame
from tests.test_arp import make_arp
from tests.test_ipv4 import make_ipv4
from tests.test_ipv6 import make_ipv6
from tests.test_protocols import make_dhcp, make_dns, make_tls
from tests.test_tcp import SYN_OPTIONS, make_tcp
from tests.test_transport import seal
from tests.test_udp import make_udp

LYING_MSS_OPTION = bytes.fromhex("02000101")  # an MSS option that claims length 0

# (name, frame, expected Protocol column, text expected somewhere in the Info column)
GALLERY: list[tuple[str, bytes, str, str]] = [
    ("empty frame", b"", "Malformed", "[malformed:"),
    ("13-byte frame", bytes(13), "Malformed", "[malformed:"),
    ("unknown ethertype", eth("88cc", bytes(20)), "0x88cc", ""),
    ("vlan tag is not unwrapped", eth("8100", bytes(30)), "0x8100", ""),
    ("802.3 length field", eth("0040", bytes(46)), "802.3", ""),
    ("arp with lying hardware length", eth("0806", make_arp(hlen=16)), "ARP", "[bad ARP:"),
    ("arp truncated", eth("0806", make_arp()[:10]), "ARP", "[bad ARP:"),
    ("ipv4 truncated header", eth("0800", b"\x45\x00"), "IPv4", "[bad IPv4:"),
    ("ipv4 IHL 0", eth("0800", make_ipv4(ihl=0, total_length=20)), "IPv4", "[bad IPv4:"),
    ("ipv4 IHL beyond the buffer", eth("0800", make_ipv4(ihl=15)), "IPv4", "[bad IPv4:"),
    ("ipv4 total length below header",
     eth("0800", make_ipv4(payload=bytes(30), total_length=19)), "IPv4", "[bad IPv4:"),
    ("ipv4 total length beyond buffer",
     eth("0800", make_ipv4(payload=bytes(10), total_length=500)), "IPv4", "[bad IPv4:"),
    ("ipv4 wrong version", eth("0800", make_ipv4(version=6)), "IPv4", "[bad IPv4:"),
    ("ipv6 truncated header", eth("86dd", b"\x60\x00"), "IPv6", "[bad IPv6:"),
    ("ipv6 payload length lie",
     eth("86dd", make_ipv6(payload=bytes(8), payload_length=60000)), "IPv6", "[bad IPv6:"),
    ("ipv6 wrong version", eth("86dd", make_ipv6(version=4)), "IPv6", "[bad IPv6:"),
    ("ipv6 extension header hides tcp",
     eth("86dd", make_ipv6(next_header=0, payload=make_tcp())), "IPv6-HopByHop", "hlim=64"),
    ("unknown ip protocol", eth("0800", make_ipv4(payload=bytes(20), proto=253)), "proto 253", "ttl=64"),
    ("ip fragment", eth("0800", make_ipv4(payload=make_tcp(), flags_frag=0x2000)), "TCP", "fragment("),
    ("tcp truncated", eth("0800", make_ipv4(payload=b"\x00\x01")), "TCP", "[bad TCP:"),
    ("tcp data offset 0", eth("0800", make_ipv4(payload=make_tcp(data_offset=0))), "TCP", "[bad TCP:"),
    ("tcp data offset 15 with no options",
     eth("0800", make_ipv4(payload=make_tcp(data_offset=15))), "TCP", "[bad TCP:"),
    ("tcp option with length 0",
     eth("0800", make_ipv4(payload=make_tcp(options=LYING_MSS_OPTION))), "TCP", "[bad options:"),
    ("udp truncated", eth("0800", make_ipv4(payload=b"\x00\x01", proto=17)), "UDP", "[bad UDP:"),
    ("udp length 0",
     eth("0800", make_ipv4(payload=make_udp(payload=bytes(10), length=0), proto=17)), "UDP", "[bad UDP:"),
    ("udp length beyond datagram",
     eth("0800", make_ipv4(payload=make_udp(payload=bytes(10), length=500), proto=17)), "UDP", "[bad UDP:"),
    ("udp port 53 with garbage", udp_frame(payload=bytes(40)), "UDP", "=> DNS?"),
    ("icmp truncated", eth("0800", make_ipv4(payload=b"\x08", proto=1)), "ICMP", "truncated"),
]

SAMPLES: dict[str, bytes] = {
    "tcp syn": tcp_frame(),
    "tcp syn with options": eth(
        "0800",
        make_ipv4(payload=seal(make_tcp(options=SYN_OPTIONS), "192.168.1.10", "192.168.1.1", 6)),
    ),
    "http request": tcp_frame(dport=8081, flags=0x18, payload=b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"),
    "tls hello": tcp_frame(dport=8443, payload=make_tls()),
    "tcp over ipv6": tcp6_frame(),
    "dns query": udp_frame(payload=make_dns()),
    "dns response": udp_frame(sport=53, dport=40000, payload=make_dns(response=True, an=2)),
    "dhcp discover": udp_frame(sport=68, dport=67, payload=make_dhcp()),
    "icmp echo": icmp_frame(),
    "arp request": arp_frame(),
}

FILTER = compile_filter(
    "(tcp and dport=443) or (udp and not dns) or arp or flags=syn or http or tls "
    "or host=192.168.1.0/24 or dst=2001:db8::/32"
)


def make_printer() -> PacketPrinter:
    console = Console(file=io.StringIO(), width=120, color_system=None, force_terminal=False)
    return PacketPrinter(console)


def run_pipeline(frame: bytes, printer: PacketPrinter) -> PacketRecord:
    """Everything the CLI does to one frame, except reading and writing files."""
    info = extract_info(frame)
    assert isinstance(info, PacketInfo)
    assert isinstance(FILTER(info), bool)
    record = build_record(1, 0.0, frame, info)
    assert record.src and record.dst and record.protocol
    assert record.summary.isascii() and record.summary.isprintable()
    assert summarize_frame(frame).isascii()
    printer.packet(record)
    return record


@pytest.mark.parametrize(
    ("frame", "protocol", "info_text"),
    [pytest.param(frame, protocol, text, id=name) for name, frame, protocol, text in GALLERY],
)
def test_hostile_frame_gallery(frame: bytes, protocol: str, info_text: str) -> None:
    record = build_record(1, 0.0, frame)
    assert record.protocol == protocol
    assert info_text in record.summary
    assert frame_info(frame) == record.summary
    run_pipeline(frame, make_printer())


def test_every_truncation_of_every_sample_is_handled() -> None:
    printer = make_printer()
    for frame in SAMPLES.values():
        for length in range(len(frame) + 1):
            run_pipeline(frame[:length], printer)


def test_every_byte_position_with_boundary_values_is_handled() -> None:
    printer = make_printer()
    for frame in SAMPLES.values():
        for position in range(len(frame)):
            for value in (0x00, 0x01, 0x7F, 0x80, 0xFF):
                mutated = bytearray(frame)
                mutated[position] = value
                run_pipeline(bytes(mutated), printer)


def test_random_structured_packets_reach_the_transport_layer_safely() -> None:
    rng = random.Random(2026)
    printer = make_printer()
    reached_transport = 0
    for _ in range(4000):
        kind = rng.choice(("ipv4", "ipv6", "other"))
        if kind == "ipv4":
            body = bytearray(rng.randbytes(rng.randint(20, 120)))
            body[0] = 0x40 | rng.choice((5, 5, 5, 6, 7, 15, 0))
            body[2:4] = len(body).to_bytes(2, "big")  # a plausible total length
            body[6:8] = b"\x40\x00"  # DF set, not a fragment
            body[9] = rng.choice((1, 6, 17, 47))
            frame = eth("0800", bytes(body))
        elif kind == "ipv6":
            body = bytearray(rng.randbytes(rng.randint(40, 140)))
            body[0] = 0x60 | (body[0] & 0x0F)
            body[4:6] = (len(body) - 40).to_bytes(2, "big")
            body[6] = rng.choice((6, 17, 58, 0, 44))
            frame = eth("86dd", bytes(body))
        else:
            frame = eth(rng.choice(("0806", "88cc", "8100", "0040")), rng.randbytes(rng.randint(0, 60)))
        record = run_pipeline(frame, printer)
        if record.src_port is not None:
            reached_transport += 1
    assert reached_transport > 100  # the fuzzer must reach the deeper layers


def test_a_capture_file_full_of_hostile_frames_is_analyzed_to_the_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "hostile.pcap"
    with create_pcap(path) as writer:
        for _name, frame, _protocol, _text in GALLERY:
            writer.write(1.0, frame)
    assert main(["-r", str(path), "--stats", "-v", "--hex"]) == 0
    captured = capsys.readouterr()
    assert f"Read {len(GALLERY)} packets" in captured.out
    assert "internal error" not in captured.err