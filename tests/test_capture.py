
import errno
import struct
import os
import socket
from typing import Any
from pathlib import Path
import pytest

from netanalyzer.capture import (
    CaptureError,
    CapturePermissionError,
    InvalidInterfaceError,
    capture_packets,
    list_interfaces,
    open_capture_socket,
    ETHERNET_LIKE_TYPES,
    interface_link_type,
    kernel_drops,
)


class FakeSocket:
    """Stands in for a real socket: hands out scripted frames, then fails."""

    def __init__(self, frames: list[bytes]) -> None:
        self.remaining = list(frames)

    def recvfrom(self, bufsize: int) -> tuple[bytes, Any]:
        if not self.remaining:
            raise OSError("socket closed")
        return self.remaining.pop(0), ("eth0", 0x0800, 0, 1, b"")


def test_list_interfaces_includes_loopback() -> None:
    assert "lo" in list_interfaces()


def test_unknown_interface_is_rejected_before_any_privileged_call() -> None:
    with pytest.raises(InvalidInterfaceError) as exc_info:
        open_capture_socket("nope0")
    assert "nope0" in str(exc_info.value)


def test_permission_error_becomes_capture_permission_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def deny(*args: object, **kwargs: object) -> None:
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(socket, "socket", deny)
    with pytest.raises(CapturePermissionError) as exc_info:
        open_capture_socket()
    assert "CAP_NET_RAW" in str(exc_info.value)


def test_capture_packets_yields_data_and_interface() -> None:
    packet = next(capture_packets(FakeSocket([b"\x01\x02\x03"])))
    assert packet.data == b"\x01\x02\x03"
    assert packet.interface == "eth0"
    assert packet.timestamp > 0


def test_max_packets_stops_without_reading_more() -> None:
    sock = FakeSocket([b"a", b"b", b"c"])
    assert [p.data for p in capture_packets(sock, max_packets=2)] == [b"a", b"b"]
    assert len(sock.remaining) == 1  # the third frame was never read


def test_receive_errors_become_capture_errors() -> None:
    with pytest.raises(CaptureError):
        next(capture_packets(FakeSocket([])))


@pytest.mark.skipif(os.geteuid() != 0, reason="raw sockets need root or CAP_NET_RAW")
def test_captures_a_real_udp_datagram_on_loopback() -> None:
    payload = b"netanalyzer-phase3-test"
    with open_capture_socket("lo") as sock:
        sock.settimeout(2.0)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.sendto(payload, ("127.0.0.1", 9))
        packets = capture_packets(sock, max_packets=200)
        assert any(payload in packet.data for packet in packets)

@pytest.mark.parametrize("code", [errno.ENETDOWN, errno.ENODEV, errno.ENXIO])
def test_interface_loss_gets_a_specific_message(code: int) -> None:
    class LostInterface:
        def recvfrom(self, bufsize: int) -> tuple[bytes, Any]:
            raise OSError(code, "gone")

    with pytest.raises(CaptureError, match="went down or was removed"):
        next(capture_packets(LostInterface()))


def test_other_receive_errors_keep_the_generic_message() -> None:
    class Broken:
        def recvfrom(self, bufsize: int) -> tuple[bytes, Any]:
            raise OSError(errno.EIO, "disk on fire")

    with pytest.raises(CaptureError, match="receive failed"):
        next(capture_packets(Broken()))


def test_empty_interface_name_is_rejected() -> None:
    with pytest.raises(InvalidInterfaceError):
        open_capture_socket("")


class _StatsSocket:
    def __init__(self, reply: bytes | Exception) -> None:
        self.reply = reply
        self.calls: list[tuple[int, int, int]] = []

    def getsockopt(self, level: int, optname: int, buflen: int) -> bytes:
        self.calls.append((level, optname, buflen))
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def test_kernel_drops_reads_the_packet_statistics_option() -> None:
    sock = _StatsSocket(struct.pack("=II", 1000, 7))
    assert kernel_drops(sock) == 7
    assert sock.calls == [(263, 6, 8)]  # SOL_PACKET, PACKET_STATISTICS, sizeof(tpacket_stats)


def test_kernel_drops_is_none_when_unavailable_or_malformed() -> None:
    assert kernel_drops(_StatsSocket(OSError("unsupported"))) is None
    assert kernel_drops(_StatsSocket(b"\x00\x01")) is None


def test_interface_link_type_reads_sysfs(tmp_path: Path) -> None:
    (tmp_path / "wg0").mkdir()
    (tmp_path / "wg0" / "type").write_text("65534\n")
    (tmp_path / "eth9").mkdir()
    (tmp_path / "eth9" / "type").write_text("1\n")
    (tmp_path / "junk").mkdir()
    (tmp_path / "junk" / "type").write_text("abc\n")
    assert interface_link_type("wg0", str(tmp_path)) == 65534
    assert interface_link_type("eth9", str(tmp_path)) == 1
    assert interface_link_type("junk", str(tmp_path)) is None
    assert interface_link_type("missing", str(tmp_path)) is None


def test_ethernet_like_types() -> None:
    assert 1 in ETHERNET_LIKE_TYPES and 772 in ETHERNET_LIKE_TYPES
    assert 65534 not in ETHERNET_LIKE_TYPES