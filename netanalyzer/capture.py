"""Raw packet capture using Linux AF_PACKET sockets."""
import errno 
import struct
import socket
import time
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Protocol

ETH_P_ALL = 0x0003  # "all protocols" (from <linux/if_ether.h>)
RECV_BUFFER_SIZE = 65535  # larger than any frame; smaller buffers silently truncate

SOL_PACKET = 263  # from <linux/socket.h>; Python's socket module does not export it
PACKET_STATISTICS = 6  # from <linux/if_packet.h>
# struct tpacket_stats is a kernel struct, so native byte order ("="), not network order
_TPACKET_STATS = struct.Struct("=II")  # tp_packets, tp_drops

_INTERFACE_GONE = {errno.ENETDOWN, errno.ENODEV, errno.ENXIO}

ARPHRD_ETHER = 1
ARPHRD_LOOPBACK = 772  # loopback hands Ethernet-style frames to AF_PACKET
ETHERNET_LIKE_TYPES = {ARPHRD_ETHER, ARPHRD_LOOPBACK}


def kernel_drops(sock: Any) -> int | None:
    """Packets the kernel dropped for this socket since the last call, or None.

    Reading the counters resets them, so call this once, at the end.
    """
    try:
        raw = sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, _TPACKET_STATS.size)
    except OSError:
        return None
    if len(raw) < _TPACKET_STATS.size:
        return None
    _received, dropped = _TPACKET_STATS.unpack_from(raw)
    return dropped


def interface_link_type(interface: str, sysfs_root: str = "/sys/class/net") -> int | None:
    """The ARPHRD_* type of an interface (1 = Ethernet), or None if unknown.

    Only call this with a name already checked against list_interfaces().
    """
    try:
        with open(f"{sysfs_root}/{interface}/type", encoding="ascii") as handle:
            return int(handle.read().strip())
    except (OSError, ValueError):
        return None

class CaptureError(Exception):
    """Base class for all capture failures."""


class CapturePermissionError(CaptureError):
    """The process lacks CAP_NET_RAW."""


class InvalidInterfaceError(CaptureError):
    """The requested network interface does not exist."""


@dataclass(frozen=True)
class CapturedPacket:
    timestamp: float  # seconds since the epoch, taken in user space
    interface: str
    data: bytes  # the complete Ethernet frame


class _Receiver(Protocol):
    def recvfrom(self, bufsize: int) -> tuple[bytes, Any]: ...


def list_interfaces() -> list[str]:
    """Names of all network interfaces, e.g. ['lo', 'eth0']."""
    return [name for _index, name in socket.if_nameindex()]


def open_capture_socket(interface: str | None = None) -> socket.socket:
    """Open a raw packet socket, optionally bound to one interface."""
    if not hasattr(socket, "AF_PACKET"):
        raise CaptureError("AF_PACKET sockets are only available on Linux")

    if interface is not None and interface not in list_interfaces():
        raise InvalidInterfaceError(
            f"unknown interface {interface!r} (available: {', '.join(list_interfaces())})"
        )

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    except PermissionError as exc:
        raise CapturePermissionError(
            "permission denied: packet capture needs root or CAP_NET_RAW "
            "(try: sudo .venv/bin/python -m netanalyzer ...)"
        ) from exc
    except OSError as exc:
        raise CaptureError(f"could not create raw socket: {exc}") from exc

    if interface is not None:
        try:
            sock.bind((interface, 0))  # protocol 0 = keep ETH_P_ALL from above
        except OSError as exc:
            sock.close()
            raise CaptureError(f"could not bind to {interface!r}: {exc}") from exc

    return sock


def capture_packets(
    sock: _Receiver, max_packets: int | None = None
) -> Iterator[CapturedPacket]:
    """Yield packets from sock until max_packets is reached (or forever if None)."""
    count = 0
    while max_packets is None or count < max_packets:
        try:
            data, address = sock.recvfrom(RECV_BUFFER_SIZE)
        except TimeoutError:
            raise  # a timeout is not a failure; let the caller decide
        except OSError as exc:
            if exc.errno in _INTERFACE_GONE:
                raise CaptureError(
                    f"the network interface went down or was removed ({exc.strerror})"
                ) from exc
            raise CaptureError(f"receive failed: {exc}") from exc
        yield CapturedPacket(timestamp=time.time(), interface=address[0], data=data)
        count += 1