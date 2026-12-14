import io
import os
import random
import stat
import struct

import pytest
from pathlib import Path

from netanalyzer.capture import CapturedPacket
from netanalyzer.packetinfo import extract_info
from netanalyzer.pcap import (
    MAGIC_MICROSECONDS,
    MAGIC_NANOSECONDS,
    MAX_PACKET_LEN,
    PcapError,
    PcapReader,
    PcapTruncatedError,
    PcapWriter,
    create_pcap,
    open_pcap,
)
from tests.frames import arp_frame, icmp_frame, tcp6_frame, tcp_frame, udp_frame
from tests.test_protocols import make_dns


def build_file(
    records: list[tuple[int, int, bytes, int | None]],
    order: str = "<",
    magic: int = MAGIC_MICROSECONDS,
    linktype: int = 1,
    major: int = 2,
    snaplen: int = 65535,
) -> bytes:
    """Hand-built pcap bytes. records: (seconds, fraction, data, orig_len or None)."""
    out = struct.pack(f"{order}IHHiIII", magic, major, 4, 0, 0, snaplen, linktype)
    for seconds, fraction, data, orig_len in records:
        original = len(data) if orig_len is None else orig_len
        out += struct.pack(f"{order}IIII", seconds, fraction, len(data), original) + data
    return out


def write_all(packets: list[tuple[float, bytes]]) -> bytes:
    buffer = io.BytesIO()
    writer = PcapWriter(buffer)
    for timestamp, data in packets:
        writer.write(timestamp, data)
    return buffer.getvalue()


def read_all(raw: bytes) -> list[CapturedPacket]:
    return list(PcapReader(io.BytesIO(raw)))


# ----------------------------------------------------------- exact format

def test_global_header_matches_the_published_layout() -> None:
    assert write_all([]) == bytes.fromhex(
        "d4c3b2a1"  # magic 0xA1B2C3D4, written little-endian
        "0200" "0400"  # version 2.4
        "00000000"  # time zone
        "00000000"  # timestamp accuracy
        "ffff0000"  # snaplen 65535
        "01000000"  # link type 1: Ethernet
    )


def test_record_header_matches_the_published_layout() -> None:
    raw = write_all([(1.5, b"abc")])
    assert raw[24:] == bytes.fromhex(
        "01000000"  # 1 second
        "20a10700"  # 500000 microseconds = 0x0007A120
        "03000000"  # captured length
        "03000000"  # original length
    ) + b"abc"


def test_fraction_that_rounds_up_to_a_full_second_carries() -> None:
    raw = write_all([(2.9999999, b"x")])
    seconds, micros = struct.unpack_from("<II", raw, 24)
    assert (seconds, micros) == (3, 0)


@pytest.mark.parametrize("timestamp", [-1.0, 2.0**32, float("nan"), float("inf"), 4294967295.9999999])
def test_writer_rejects_timestamps_that_do_not_fit(timestamp: float) -> None:
    with pytest.raises(ValueError):
        PcapWriter(io.BytesIO()).write(timestamp, b"x")


def test_writer_accepts_the_largest_32_bit_timestamp() -> None:
    assert read_all(write_all([(4294967295.0, b"x")]))[0].timestamp == 4294967295.0


# ------------------------------------------------------------- round trip

def test_round_trip_preserves_bytes_and_timestamps() -> None:
    frames = [
        tcp_frame(payload=b"GET / HTTP/1.1\r\n\r\n"), tcp6_frame(),
        udp_frame(payload=make_dns()), icmp_frame(), arp_frame(),
    ]
    stamped = [(1_700_000_000.0 + i + 0.123456, frame) for i, frame in enumerate(frames)]
    packets = read_all(write_all(stamped))
    assert [p.data for p in packets] == frames
    for packet, (timestamp, _frame) in zip(packets, stamped):
        assert abs(packet.timestamp - timestamp) < 1e-6
    assert extract_info(packets[0].data) == extract_info(frames[0])


def test_empty_capture_has_no_packets() -> None:
    assert read_all(write_all([])) == []


def test_zero_length_packet_is_valid() -> None:
    assert [p.data for p in read_all(write_all([(1.0, b"")]))] == [b""]


def test_snaplen_truncates_but_remembers_the_original_length() -> None:
    buffer = io.BytesIO()
    PcapWriter(buffer, snaplen=4).write(1.0, b"0123456789")
    raw = buffer.getvalue()
    _sec, _usec, incl, orig = struct.unpack_from("<IIII", raw, 24)
    assert (incl, orig) == (4, 10)
    assert [p.data for p in read_all(raw)] == [b"0123"]


# ----------------------------------------------------- other formats (read)

def test_big_endian_file_is_read_correctly() -> None:
    raw = build_file([(100, 250_000, b"hello", None)], order=">")
    assert raw[:4] == bytes.fromhex("a1b2c3d4")  # the opposite byte order on disk
    (packet,) = read_all(raw)
    assert packet.data == b"hello" and packet.timestamp == 100.25


def test_nanosecond_files_use_the_right_divisor() -> None:
    little = read_all(build_file([(100, 250_000_000, b"x", None)], magic=MAGIC_NANOSECONDS))
    assert little[0].timestamp == 100.25
    big = read_all(build_file([(100, 250_000_000, b"x", None)], order=">", magic=MAGIC_NANOSECONDS))
    assert big[0].timestamp == 100.25


def test_nanosecond_flag_is_exposed() -> None:
    assert PcapReader(io.BytesIO(build_file([], magic=MAGIC_NANOSECONDS))).nanosecond
    assert not PcapReader(io.BytesIO(build_file([]))).nanosecond


# ------------------------------------------------------------- bad headers

@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"", "too short"),
        (b"\xd4\xc3\xb2\xa1\x02\x00", "too short"),
        (b"x" * 40, "not a pcap file"),
        (bytes.fromhex("0a0d0d0a") + bytes(40), "pcapng"),
        (build_file([], linktype=113), "unsupported link type 113"),
        (build_file([], major=3), "unsupported pcap version 3"),
    ],
)
def test_bad_global_headers_are_rejected_with_a_clear_message(raw: bytes, message: str) -> None:
    with pytest.raises(PcapError, match=message):
        PcapReader(io.BytesIO(raw))


# ------------------------------------------------------ hostile and cut files

def test_every_prefix_of_a_file_is_handled() -> None:
    raw = write_all([(1.0, b"abc"), (2.0, b"defgh")])
    first_end, second_end = 24 + 16 + 3, len(raw)
    expected = [b"abc", b"defgh"]
    for length in range(len(raw) + 1):
        prefix = raw[:length]
        if length < 24:
            with pytest.raises(PcapError):
                PcapReader(io.BytesIO(prefix))
            continue
        got: list[bytes] = []
        try:
            for packet in PcapReader(io.BytesIO(prefix)):
                got.append(packet.data)
        except PcapTruncatedError:
            assert length not in (24, first_end, second_end)  # not a clean boundary
        else:
            assert length in (24, first_end, second_end)  # clean ends are not errors
        complete = sum(1 for end in (first_end, second_end) if length >= end)
        assert got == expected[:complete]  # complete packets are always delivered


def test_a_huge_captured_length_is_rejected_before_any_read() -> None:
    raw = build_file([]) + struct.pack("<IIII", 1, 0, 0x7FFFFFFF, 0x7FFFFFFF)
    with pytest.raises(PcapError, match="corrupt") as exc_info:
        read_all(raw)
    assert not isinstance(exc_info.value, PcapTruncatedError)  # corruption, not truncation


def test_the_captured_length_limit_boundary() -> None:
    ok = build_file([(1, 0, bytes(MAX_PACKET_LEN), None)])
    assert len(read_all(ok)[0].data) == MAX_PACKET_LEN
    too_big = build_file([]) + struct.pack("<IIII", 1, 0, MAX_PACKET_LEN + 1, MAX_PACKET_LEN + 1)
    with pytest.raises(PcapError):
        read_all(too_big)


def test_captured_length_larger_than_original_length_is_rejected() -> None:
    with pytest.raises(PcapError, match="exceeds"):
        read_all(build_file([(1, 0, b"abcd", 2)]))


def test_mutated_files_only_ever_raise_pcap_error() -> None:
    rng = random.Random(4242)
    samples = [
        write_all([(1.0, tcp_frame()), (2.0, udp_frame(payload=make_dns())), (3.0, arp_frame())]),
        build_file([(5, 1, b"abc", None), (6, 2, b"defg", 10)], order=">"),
        build_file([(5, 1, b"abc", None)], magic=MAGIC_NANOSECONDS),
    ]
    delivered = 0
    for _ in range(4000):
        data = bytearray(rng.choice(samples))
        for _ in range(rng.randint(1, 4)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        mutated = bytes(data[: rng.randint(0, len(data))])
        try:
            for packet in PcapReader(io.BytesIO(mutated)):
                delivered += 1
                assert len(packet.data) <= MAX_PACKET_LEN
        except PcapError:
            pass
    assert delivered > 0  # the fuzzer must actually reach the success path


# ------------------------------------------------------------ files on disk

def test_create_pcap_makes_a_private_file_and_never_overwrites(tmp_path: object) -> None:
    path = tmp_path / "capture.pcap"  # type: ignore[operator]
    with create_pcap(path) as writer:
        writer.write(1.0, b"abc")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    with pytest.raises(PcapError, match="refusing to overwrite"):
        create_pcap(path)
    with open_pcap(path) as reader:
        assert [p.data for p in reader] == [b"abc"]


def test_open_pcap_reports_bad_files_and_missing_files(tmp_path: object) -> None:
    garbage = tmp_path / "garbage.pcap"  # type: ignore[operator]
    garbage.write_bytes(b"this is definitely not a capture file")
    with pytest.raises(PcapError):
        open_pcap(garbage)
    with pytest.raises(FileNotFoundError):
        open_pcap(tmp_path / "missing.pcap")  # type: ignore[operator]


class _RecordingFile:
    def __init__(self) -> None:
        self.writes: list[bytes] = []

    def write(self, data: bytes) -> int:
        self.writes.append(bytes(data))
        return len(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        pass


def test_each_packet_is_written_with_a_single_write_call() -> None:
    recorder = _RecordingFile()
    writer = PcapWriter(recorder)  # type: ignore[arg-type]
    assert len(recorder.writes) == 1  # the global header
    writer.write(1.0, b"abcdef")
    assert len(recorder.writes) == 2  # record header and data together
    assert recorder.writes[1][16:] == b"abcdef"