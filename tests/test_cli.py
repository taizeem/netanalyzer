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

def _eth_frame(ethertype: str, payload: bytes) -> bytes:
    return bytes.fromhex("ffffffffffff" "001122334455" + ethertype) + payload


def test_summarize_frame_describes_an_undecoded_ethertype() -> None:
    # 0x88CC (LLDP) is not decoded, so only the Ethernet line appears
    frame = _eth_frame("88cc", bytes(28))
    assert summarize_frame(frame) == "00:11:22:33:44:55 -> ff:ff:ff:ff:ff:ff  0x88cc"


def test_summarize_frame_decodes_ipv4() -> None:
    from tests.test_ipv4 import make_ipv4

    line = summarize_frame(_eth_frame("0800", make_ipv4(payload=b"x" * 20) + bytes(6)))
    assert line == (
        "00:11:22:33:44:55 -> ff:ff:ff:ff:ff:ff  IPv4  "
        "192.168.1.10 -> 192.168.1.1  TCP  ttl=64"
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

    line = summarize_frame(_eth_frame("86dd", make_ipv6(next_header=6)))
    assert line == (
        "00:11:22:33:44:55 -> ff:ff:ff:ff:ff:ff  IPv6  "
        "2001:db8::1 -> 2001:db8::2  TCP  hlim=64"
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