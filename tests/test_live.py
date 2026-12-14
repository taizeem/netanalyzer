"""Live tests: real kernel-generated traffic on the loopback interface (root only)."""

import os
import socket

import pytest

from netanalyzer.capture import capture_packets, open_capture_socket
from netanalyzer.ethernet import EtherType, MalformedFrameError, parse_ethernet
from netanalyzer.ipv4 import IPv4Error, parse_ipv4
from netanalyzer.ipv6 import IPv6Error, parse_ipv6
from netanalyzer.tcp import TcpError, TcpFlags, TcpSegment, parse_tcp
from netanalyzer.udp import UdpError, parse_udp

pytestmark = pytest.mark.skipif(
    os.geteuid() != 0, reason="raw sockets need root or CAP_NET_RAW"
)
MASK = 0xFFFFFFFF  # sequence numbers wrap at 2**32


def _drain(sock: socket.socket) -> list[bytes]:
    """Frames already queued on the capture socket, until it goes quiet."""
    frames: list[bytes] = []
    try:
        for packet in capture_packets(sock, max_packets=2000):
            frames.append(packet.data)
    except TimeoutError:
        pass
    return frames


def _tcp_segments(frames: list[bytes], port: int) -> list[TcpSegment]:
    segments: list[TcpSegment] = []
    seen: set[tuple[int, int, int, int, int, bytes]] = set()
    for frame in frames:
        try:
            ethernet = parse_ethernet(frame)
            if ethernet.ethertype != EtherType.IPV4:
                continue
            ip = parse_ipv4(ethernet.payload)
            if ip.protocol != 6:
                continue
            tcp = parse_tcp(ip.payload)
        except (MalformedFrameError, IPv4Error, TcpError):
            continue
        if port not in (tcp.src_port, tcp.dst_port):
            continue
        key = (tcp.src_port, tcp.dst_port, tcp.seq, tcp.ack, int(tcp.flags), tcp.payload)
        if key in seen:  # the same segment captured twice is not a new segment
            continue
        seen.add(key)
        segments.append(tcp)
    return segments


def test_live_tcp_conversation_follows_the_handshake_arithmetic() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    with server, open_capture_socket("lo") as sock:  # capture first, so nothing is missed
        sock.settimeout(2.0)
        with socket.create_connection(("127.0.0.1", port)) as client:
            conn, _ = server.accept()
            with conn:
                client.sendall(b"hello")
                assert conn.recv(5) == b"hello"
        segments = _tcp_segments(_drain(sock), port)

    listing = [(s.src_port, s.dst_port, s.flag_string, s.seq, s.ack) for s in segments]
    syn = next((s for s in segments if s.flags == TcpFlags.SYN), None)
    assert syn is not None, f"no SYN captured: {listing}"
    synack = next((s for s in segments if s.flags == TcpFlags.SYN | TcpFlags.ACK), None)
    assert synack is not None, f"no SYN,ACK captured: {listing}"
    ack = next(
        (s for s in segments
         if s.flags == TcpFlags.ACK and s.src_port == syn.src_port and s.seq == (syn.seq + 1) & MASK),
        None,
    )
    assert ack is not None, f"no handshake ACK captured: {listing}"

    assert syn.dst_port == port and synack.src_port == port
    assert synack.ack == (syn.seq + 1) & MASK  # a SYN consumes one sequence number
    assert ack.ack == (synack.seq + 1) & MASK

    (data,) = [s for s in segments if s.payload == b"hello"]
    assert data.src_port != port and data.flags & TcpFlags.PSH
    # the server acknowledges exactly 5 more bytes
    assert any(s.src_port == port and s.ack == (data.seq + 5) & MASK for s in segments)
    assert any(s.flags & TcpFlags.FIN for s in segments)


def test_live_udp_to_a_closed_port_produces_an_icmp_port_unreachable() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]  # now closed again, so nothing listens here
    with open_capture_socket("lo") as sock:
        sock.settimeout(2.0)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.sendto(b"live-udp-test", ("127.0.0.1", port))
        frames = _drain(sock)

    datagram_seen = icmp_unreachable_seen = False
    for frame in frames:
        try:
            ethernet = parse_ethernet(frame)
            if ethernet.ethertype != EtherType.IPV4:
                continue
            ip = parse_ipv4(ethernet.payload)
            if ip.protocol == 17:
                udp = parse_udp(ip.payload)
                datagram_seen |= udp.dst_port == port and udp.payload == b"live-udp-test"
            elif ip.protocol == 1 and ip.payload[:2] == bytes([3, 3]):  # type 3, code 3
                icmp_unreachable_seen = True
        except (MalformedFrameError, IPv4Error, UdpError):
            continue
    assert datagram_seen and icmp_unreachable_seen


def test_live_udp_over_ipv6_loopback() -> None:
    try:
        receiver = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        receiver.bind(("::1", 0))
    except OSError:
        pytest.skip("IPv6 loopback is not available")
    with receiver:
        port = receiver.getsockname()[1]
        with open_capture_socket("lo") as sock:
            sock.settimeout(2.0)
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sender:
                sender.sendto(b"live-udp6-test", ("::1", port))
            frames = _drain(sock)

    for frame in frames:
        try:
            ethernet = parse_ethernet(frame)
            if ethernet.ethertype != EtherType.IPV6:
                continue
            ip = parse_ipv6(ethernet.payload)
            if ip.next_header != 17:
                continue
            udp = parse_udp(ip.payload)
        except (MalformedFrameError, IPv6Error, UdpError):
            continue
        if udp.dst_port == port and udp.payload == b"live-udp6-test":
            assert str(ip.src) == "::1" and str(ip.dst) == "::1"
            return
    pytest.fail("the IPv6 datagram was not captured")