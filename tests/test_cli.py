from pathlib import Path
import pytest
import signal
import struct
from typing import Any

from netanalyzer.__main__ import main
from netanalyzer.__main__ import summarize_frame
from tests.frames import arp_frame, tcp_frame, udp_frame
from netanalyzer.pcap import create_pcap
from netanalyzer.display import PacketPrinter



class _ScriptedSocket:
    """Stands in for a capture socket: hands out scripted frames, then simulates Ctrl+C."""

    def __init__(self, frames: list[bytes], drops: int = 0) -> None:
        self.frames = list(frames)
        self.drops = drops

    def __enter__(self) -> "_ScriptedSocket":
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None

    def recvfrom(self, bufsize: int) -> tuple[bytes, Any]:
        if not self.frames:
            raise KeyboardInterrupt
        return self.frames.pop(0), ("eth0", 0x0800, 0, 1, b"")

    def getsockopt(self, level: int, optname: int, buflen: int) -> bytes:
        return struct.pack("=II", 0, self.drops)


def _run(
    monkeypatch: pytest.MonkeyPatch, frames: list[bytes], argv: list[str], drops: int = 0
) -> int:
    monkeypatch.setattr(
        "netanalyzer.__main__.open_capture_socket",
        lambda interface=None: _ScriptedSocket(frames, drops),
    )
    return main(argv)


def test_filter_hides_non_matching_packets(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(monkeypatch, [udp_frame(), tcp_frame(), arp_frame()], ["--filter", "tcp"]) == 0
    out = capsys.readouterr().out
    assert "51514 -> 443" in out
    assert "40000 -> 53" not in out
    assert "ARP" not in out
    assert any(line.startswith("    2  ") for line in out.splitlines())  # capture index, not match index
    assert "Captured 3 packets, 1 matched the filter" in out


def test_count_limits_matching_packets_not_all_packets(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    frames = [tcp_frame(), udp_frame(), udp_frame(sport=40001)]
    assert _run(monkeypatch, frames, ["--filter", "udp", "-c", "1"]) == 0
    out = capsys.readouterr().out
    assert "40000 -> 53" in out and "40001" not in out
    assert "Captured 2 packets, 1 matched the filter" in out


def test_without_a_filter_everything_is_shown(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(monkeypatch, [tcp_frame(), udp_frame()], []) == 0
    out = capsys.readouterr().out
    assert "Captured 2 packets" in out and "matched" not in out


def test_malformed_frames_do_not_crash_a_filtered_capture(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(monkeypatch, [b"\x01\x02", tcp_frame()], ["--filter", "not tcp"]) == 0
    out = capsys.readouterr().out
    assert "[malformed" in out
    assert "Captured 2 packets, 1 matched the filter" in out


def test_invalid_filter_is_a_usage_error_before_any_socket_is_opened(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def must_not_open(interface: str | None = None) -> None:
        raise AssertionError("the socket must not be opened for an invalid filter")

    monkeypatch.setattr("netanalyzer.__main__.open_capture_socket", must_not_open)
    with pytest.raises(SystemExit) as exc_info:
        main(["--filter", "tcp and"])
    assert exc_info.value.code == 2
    assert "invalid filter" in capsys.readouterr().err


    
def test_list_interfaces_prints_loopback(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--list-interfaces"]) == 0
    assert "lo" in capsys.readouterr().out.splitlines()


def test_invalid_interface_returns_error_code(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["-i", "nope0"]) == 1
    assert "nope0" in capsys.readouterr().err


def test_count_below_one_is_rejected() -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--count", "0"])
    assert exc_info.value.code == 2  # argparse's exit code for usage errors

def _eth_frame(ethertype: str, payload: bytes) -> bytes:
    return bytes.fromhex("ffffffffffff" "001122334455" + ethertype) + payload


def test_summarize_frame_describes_an_undecoded_ethertype() -> None:
    # 0x88CC (LLDP) is not decoded, so only the Ethernet line appears
    frame = _eth_frame("88cc", bytes(28))
    assert summarize_frame(frame) == "00:11:22:33:44:55 -> ff:ff:ff:ff:ff:ff  0x88cc"


def test_summarize_frame_decodes_ipv4() -> None:
    from tests.test_ipv4 import make_ipv4

    line = summarize_frame(_eth_frame("0800", make_ipv4(payload=b"x" * 20, proto=47) + bytes(6)))
    assert line == (
        "00:11:22:33:44:55 -> ff:ff:ff:ff:ff:ff  IPv4  "
        "192.168.1.10 -> 192.168.1.1  proto 47  ttl=64"
    )

def test_summarize_frame_flags_ipv4_fragments_and_bad_checksums() -> None:
    from tests.test_ipv4 import make_ipv4

    fragment = summarize_frame(_eth_frame("0800", make_ipv4(flags_frag=0x20B9)))
    assert "fragment(id=1, offset=1480, more=True)" in fragment
    bad = summarize_frame(_eth_frame("0800", make_ipv4(checksum=0xFFFF)))
    assert "[bad checksum]" in bad


def test_summarize_frame_survives_a_truncated_ip_header() -> None:
    assert "bad IPv4" in summarize_frame(_eth_frame("0800", b"\x45\x00"))
    assert "bad IPv6" in summarize_frame(_eth_frame("86dd", b"\x60\x00"))


def test_summarize_frame_decodes_ipv6() -> None:
    from tests.test_ipv6 import make_ipv6

    line = summarize_frame(_eth_frame("86dd", make_ipv6(next_header=59)))
    assert line == (
        "00:11:22:33:44:55 -> ff:ff:ff:ff:ff:ff  IPv6  "
        "2001:db8::1 -> 2001:db8::2  IPv6-NoNxt  hlim=64"
    )

def test_summarize_frame_reports_malformed_input_without_raising() -> None:
    assert "malformed" in summarize_frame(b"\x00\x01")

def _arp_frame(payload: bytes) -> bytes:
    return bytes.fromhex("ffffffffffff" "001122334455" "0806") + payload


def test_summarize_frame_decodes_arp_request() -> None:
    from tests.test_arp import make_arp  # reuse the packet builder

    line = summarize_frame(_arp_frame(make_arp() + bytes(18)))
    assert line == (
        "00:11:22:33:44:55 -> ff:ff:ff:ff:ff:ff  ARP  who has 192.168.1.1? tell 192.168.1.10"
    )


def test_summarize_frame_survives_a_truncated_arp_payload() -> None:
    line = summarize_frame(_arp_frame(b"\x00\x01\x08\x00"))
    assert "bad ARP" in line

def test_summarize_frame_decodes_a_tcp_syn_with_options() -> None:
    from tests.test_ipv4 import make_ipv4
    from tests.test_tcp import make_tcp
    from tests.test_transport import seal

    segment = seal(make_tcp(flags=0x02, options=bytes.fromhex("020405b4")),
                   "192.168.1.10", "192.168.1.1", 6)
    line = summarize_frame(_eth_frame("0800", make_ipv4(payload=segment)))
    assert line == (
        "00:11:22:33:44:55 -> ff:ff:ff:ff:ff:ff  IPv4  "
        "192.168.1.10 -> 192.168.1.1  TCP  ttl=64  "
        "51514 -> 443 [SYN] seq=1000 ack=0 win=64240 len=0 opts=[MSS=1460]  => TLS?"
    )


def test_summarize_frame_decodes_tcp_over_ipv6() -> None:
    from tests.test_ipv6 import make_ipv6
    from tests.test_tcp import make_tcp
    from tests.test_transport import seal

    segment = seal(make_tcp(flags=0x12, ack=1001), "2001:db8::1", "2001:db8::2", 6)
    line = summarize_frame(_eth_frame("86dd", make_ipv6(payload=segment, next_header=6)))
    assert line.endswith("51514 -> 443 [SYN,ACK] seq=1000 ack=1001 win=64240 len=0  => TLS?")


def test_summarize_frame_decodes_udp() -> None:
    from tests.test_ipv4 import make_ipv4
    from tests.test_transport import seal
    from tests.test_udp import make_udp

    datagram = seal(make_udp(payload=b"hello"), "192.168.1.10", "192.168.1.1", 17)
    line = summarize_frame(_eth_frame("0800", make_ipv4(payload=datagram, proto=17)))
    assert line.endswith("UDP  ttl=64  40000 -> 53 len=5  => DNS?")

def test_udp_zero_checksum_is_fine_over_ipv4_but_bad_over_ipv6() -> None:
    from tests.test_ipv4 import make_ipv4
    from tests.test_ipv6 import make_ipv6
    from tests.test_udp import make_udp

    v4 = summarize_frame(_eth_frame("0800", make_ipv4(payload=make_udp(payload=b"hi"), proto=17)))
    assert "checksum" not in v4
    v6 = summarize_frame(_eth_frame("86dd", make_ipv6(payload=make_udp(payload=b"hi"), next_header=17)))
    assert "[bad udp checksum]" in v6


def test_summarize_frame_flags_a_corrupted_tcp_segment() -> None:
    from tests.test_ipv4 import make_ipv4
    from tests.test_tcp import make_tcp
    from tests.test_transport import seal

    segment = bytearray(seal(make_tcp(payload=b"data"), "192.168.1.10", "192.168.1.1", 6))
    segment[-1] ^= 0x01
    line = summarize_frame(_eth_frame("0800", make_ipv4(payload=bytes(segment))))
    assert "[bad tcp checksum]" in line
    assert "[bad checksum]" not in line  # the IP header itself is fine


def test_summarize_frame_survives_truncated_transport_headers() -> None:
    from tests.test_ipv4 import make_ipv4

    assert "bad TCP" in summarize_frame(_eth_frame("0800", make_ipv4(payload=b"\x00\x01")))
    assert "bad UDP" in summarize_frame(_eth_frame("0800", make_ipv4(payload=b"\x00\x01", proto=17)))


def test_summarize_frame_does_not_decode_ip_fragments() -> None:
    from tests.test_ipv4 import make_ipv4
    from tests.test_tcp import make_tcp

    line = summarize_frame(_eth_frame("0800", make_ipv4(payload=make_tcp(), flags_frag=0x2000)))
    assert "fragment(" in line
    assert "51514" not in line

def test_summarize_frame_identifies_http_by_payload_on_any_port() -> None:
    from tests.test_ipv4 import make_ipv4
    from tests.test_tcp import make_tcp
    from tests.test_transport import seal

    request = b"GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n"
    segment = seal(make_tcp(flags=0x18, dst_port=8081, payload=request),
                   "192.168.1.10", "192.168.1.1", 6)
    line = summarize_frame(_eth_frame("0800", make_ipv4(payload=segment)))
    assert line.endswith(f"len={len(request)}  => HTTP GET /index.html")


def test_summarize_frame_identifies_dns_query() -> None:
    from tests.test_ipv4 import make_ipv4
    from tests.test_protocols import make_dns
    from tests.test_transport import seal
    from tests.test_udp import make_udp

    message = make_dns()
    datagram = seal(make_udp(payload=message), "192.168.1.10", "192.168.1.1", 17)
    line = summarize_frame(_eth_frame("0800", make_ipv4(payload=datagram, proto=17)))
    assert line.endswith(f"40000 -> 53 len={len(message)}  => DNS query A example.com")


def test_summarize_frame_describes_icmp() -> None:
    from tests.test_ipv4 import make_ipv4
    from tests.test_ipv6 import make_ipv6

    ping = bytes([8, 0, 0, 0, 0, 1, 0, 1]) + b"abcd"
    assert summarize_frame(_eth_frame("0800", make_ipv4(payload=ping, proto=1))).endswith(
        "ICMP  ttl=64  echo request"
    )
    neighbor = summarize_frame(_eth_frame("86dd", make_ipv6(payload=bytes([135, 0, 0, 0]), next_header=58)))
    assert neighbor.endswith("ICMPv6  hlim=64  neighbor solicitation")
    truncated = summarize_frame(_eth_frame("0800", make_ipv4(payload=b"\x08", proto=1)))
    assert truncated.endswith("ICMP  ttl=64  truncated")

def test_output_is_a_table_with_endpoints_and_ports(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(monkeypatch, [tcp_frame()], []) == 0
    out = capsys.readouterr().out
    assert "Source" in out and "Destination" in out and "Proto" in out
    assert "192.168.1.10:51514" in out and "192.168.1.1:443" in out


def test_stats_are_printed_only_when_requested(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    frames = [tcp_frame(), tcp_frame(), udp_frame()]
    assert _run(monkeypatch, frames, []) == 0
    assert "Capture statistics" not in capsys.readouterr().out

    assert _run(monkeypatch, frames, ["--stats"]) == 0
    out = capsys.readouterr().out
    assert "Capture statistics" in out and "Total packets" in out
    assert "66.7%" in out and "33.3%" in out
    assert "192.168.1.10" in out


def test_stats_cover_only_packets_that_matched_the_filter(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(monkeypatch, [tcp_frame(), udp_frame()], ["--filter", "udp", "--stats"]) == 0
    out = capsys.readouterr().out
    assert "100.0%" in out
    assert "Captured 2 packets, 1 matched the filter" in out


def test_verbose_adds_the_link_layer_summary(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(monkeypatch, [arp_frame()], ["-v"]) == 0
    assert "eth0: 00:11:22:33:44:55 -> ff:ff:ff:ff:ff:ff  ARP" in capsys.readouterr().out


def test_hostile_markup_in_a_packet_is_displayed_not_interpreted(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    request = b"GET /[bold]hi[/bold] HTTP/1.1\r\n\r\n"
    frame = tcp_frame(dport=8081, flags=0x18, payload=request)
    assert _run(monkeypatch, [frame], []) == 0
    assert "GET /[bold]hi[/bold]" in capsys.readouterr().out

def test_write_saves_only_matching_packets_and_read_replays_them(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    path = tmp_path / "out.pcap"
    frames = [tcp_frame(), udp_frame(), udp_frame(sport=40001)]
    assert _run(monkeypatch, frames, ["--filter", "udp", "-w", str(path)]) == 0
    assert f"Saved 2 packets to {path}" in capsys.readouterr().out

    assert main(["-r", str(path)]) == 0  # no socket is opened, no root needed
    out = capsys.readouterr().out
    assert "40000 -> 53" in out and "40001 -> 53" in out and "51514" not in out
    assert "Read 2 packets" in out


def test_read_supports_filter_count_and_stats(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    path = tmp_path / "all.pcap"
    assert _run(monkeypatch, [tcp_frame(), udp_frame(), tcp_frame(sport=1)], ["-w", str(path)]) == 0
    capsys.readouterr()

    assert main(["-r", str(path), "--filter", "tcp", "--stats"]) == 0
    out = capsys.readouterr().out
    assert "Read 3 packets, 2 matched the filter" in out
    assert "Capture statistics" in out and "100.0%" in out

    assert main(["-r", str(path), "-c", "1"]) == 0
    assert "Read 1 packets" in capsys.readouterr().out


def test_read_and_write_together_extract_a_subset(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    source, subset = tmp_path / "source.pcap", tmp_path / "subset.pcap"
    with create_pcap(source) as writer:
        for frame in (tcp_frame(), udp_frame(), arp_frame()):
            writer.write(1.0, frame)
    assert main(["-r", str(source), "--filter", "arp", "-w", str(subset)]) == 0
    assert "Saved 1 packets" in capsys.readouterr().out
    assert main(["-r", str(subset)]) == 0
    assert "Read 1 packets" in capsys.readouterr().out


def test_a_truncated_capture_gives_a_warning_and_keeps_the_good_packets(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    path = tmp_path / "cut.pcap"
    assert _run(monkeypatch, [tcp_frame(), udp_frame()], ["-w", str(path)]) == 0
    capsys.readouterr()
    path.write_bytes(path.read_bytes()[:-5])  # the second packet loses its last bytes

    assert main(["-r", str(path)]) == 0
    captured = capsys.readouterr()
    assert "warning" in captured.err and "truncated" in captured.err
    assert "51514 -> 443" in captured.out and "Read 1 packets" in captured.out


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"this is definitely not a capture file", "not a pcap file"),
        (bytes.fromhex("0a0d0d0a") + bytes(40), "pcapng"),
        (b"", "too short"),
    ],
)
def test_bad_capture_files_are_reported_not_crashed_on(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, content: bytes, message: str
) -> None:
    path = tmp_path / "bad.pcap"
    path.write_bytes(content)
    assert main(["-r", str(path)]) == 1
    assert message in capsys.readouterr().err


def test_reading_a_missing_file_is_an_error(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    assert main(["-r", str(tmp_path / "missing.pcap")]) == 1
    assert "error" in capsys.readouterr().err


def test_write_refuses_to_overwrite_an_existing_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    path = tmp_path / "precious.pcap"
    path.write_bytes(b"precious")
    assert _run(monkeypatch, [tcp_frame()], ["-w", str(path)]) == 1
    assert "refusing to overwrite" in capsys.readouterr().err
    assert path.read_bytes() == b"precious"


def test_reading_and_writing_the_same_file_cannot_destroy_it(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    path = tmp_path / "same.pcap"
    with create_pcap(path) as writer:
        writer.write(1.0, tcp_frame())
    before = path.read_bytes()
    assert main(["-r", str(path), "-w", str(path)]) == 1
    assert path.read_bytes() == before


def test_read_cannot_be_combined_with_an_interface(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["-r", str(tmp_path / "x.pcap"), "-i", "lo"])
    assert exc_info.value.code == 2


def test_extreme_timestamps_do_not_crash_the_display(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    from tests.test_pcap import build_file

    path = tmp_path / "times.pcap"
    path.write_bytes(build_file([(0, 0, tcp_frame(), None), (0xFFFFFFFF, 999_999, tcp_frame(), None)]))
    assert main(["-r", str(path)]) == 0
    assert "Read 2 packets" in capsys.readouterr().out

def test_internal_error_on_one_packet_is_contained(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import netanalyzer.__main__ as cli

    real_extract = cli.extract_info
    calls = {"count": 0}

    def flaky(data: bytes):  # type: ignore[no-untyped-def]
        calls["count"] += 1
        if calls["count"] == 2:
            raise RuntimeError("simulated parser bug")
        return real_extract(data)

    monkeypatch.setattr(cli, "extract_info", flaky)
    frames = [tcp_frame(), udp_frame(), tcp_frame(sport=1)]
    assert _run(monkeypatch, frames, []) == 0
    captured = capsys.readouterr()
    assert "internal error on packet 2" in captured.err
    assert "RuntimeError: simulated parser bug" in captured.err
    assert "51514 -> 443 [SYN]" in captured.out  # packet 1
    assert "1 -> 443 [SYN]" in captured.out  # packet 3 still processed
    assert "40000 -> 53" not in captured.out  # the failed packet is not shown
    assert "Captured 3 packets" in captured.out
    assert "1 packets could not be analyzed" in captured.err


def test_internal_error_reports_are_rate_limited(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import netanalyzer.__main__ as cli

    def always_fails(data: bytes):  # type: ignore[no-untyped-def]
        raise RuntimeError("bug")

    monkeypatch.setattr(cli, "extract_info", always_fails)
    assert _run(monkeypatch, [tcp_frame()] * 20, []) == 0
    err = capsys.readouterr().err
    assert err.count("internal error on packet") == cli.MAX_ERROR_REPORTS
    assert "further internal errors will be counted but not shown" in err
    assert "20 packets could not be analyzed" in err


def test_a_broken_pipe_ends_the_run_quietly(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def closed_pipe(self: PacketPrinter, line: object) -> None:
        raise BrokenPipeError

    monkeypatch.setattr(PacketPrinter, "emit", closed_pipe)
    assert _run(monkeypatch, [tcp_frame()], []) == 0
    assert "error" not in capsys.readouterr().err


def test_kernel_drops_are_reported(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(monkeypatch, [tcp_frame()], [], drops=42) == 0
    assert "kernel dropped 42 packets" in capsys.readouterr().err


def test_no_drop_warning_when_nothing_was_dropped(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(monkeypatch, [tcp_frame()], [], drops=0) == 0
    assert "dropped" not in capsys.readouterr().err


def test_non_ethernet_interface_gets_a_warning(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("netanalyzer.__main__.interface_link_type", lambda name: 65534)
    assert _run(monkeypatch, [tcp_frame()], ["-i", "tun0"]) == 0
    assert "tun0 is not an Ethernet interface" in capsys.readouterr().err


def test_ethernet_interface_gets_no_warning(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("netanalyzer.__main__.interface_link_type", lambda name: 1)
    assert _run(monkeypatch, [tcp_frame()], ["-i", "eth0"]) == 0
    assert "warning" not in capsys.readouterr().err


def test_main_restores_the_sigterm_handler(monkeypatch: pytest.MonkeyPatch) -> None:
    before = signal.getsignal(signal.SIGTERM)
    assert _run(monkeypatch, [tcp_frame()], []) == 0
    assert signal.getsignal(signal.SIGTERM) == before