from pathlib import Path

import pytest

from netanalyzer.__main__ import main
from netanalyzer.pcap import create_pcap
from netanalyzer.records import build_record
from tests.frames import sample_frames

# Highest verified layer per frame, in sample_frames() order
EXPECTED = [
    "TCP", "TCP", "HTTP", "HTTP", "TLS", "DNS", "DNS", "DHCP",
    "ICMP", "ARP", "TCP", "UDP", "0x88cc", "IPv4",
]


def test_every_sample_frame_decodes_as_documented() -> None:
    frames = sample_frames()
    assert len(frames) == len(EXPECTED)
    got = [build_record(i, 0.0, frame).protocol for i, (_name, frame) in enumerate(frames, 1)]
    assert got == EXPECTED


def test_the_sample_capture_round_trips_through_the_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "sample.pcap"
    with create_pcap(path) as writer:
        for index, (_name, frame) in enumerate(sample_frames()):
            writer.write(1_700_000_000.0 + index * 0.001, frame)
    assert main(["-r", str(path), "--stats"]) == 0
    captured = capsys.readouterr()
    assert f"Read {len(EXPECTED)} packets" in captured.out
    assert "internal error" not in captured.err
    for name in ("HTTP", "TLS", "DNS", "DHCP", "ICMP", "ARP"):
        assert name in captured.out