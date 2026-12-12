import pytest

from netanalyzer.__main__ import main
from netanalyzer.__main__ import summarize_frame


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

def test_summarize_frame_describes_a_non_arp_frame() -> None:
    # IPv4 EtherType (0x0800): the payload is not decoded yet, so only the Ethernet line appears
    frame = bytes.fromhex("ffffffffffff" "001122334455" "0800") + bytes(28)
    assert summarize_frame(frame) == "00:11:22:33:44:55 -> ff:ff:ff:ff:ff:ff  IPv4"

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