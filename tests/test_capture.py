import os
import socket
from typing import Any

import pytest

from netanalyzer.capture import (
    CaptureError,
    CapturePermissionError,
    InvalidInterfaceError,
    capture_packets,
    list_interfaces,
    open_capture_socket,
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