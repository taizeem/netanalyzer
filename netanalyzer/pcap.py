"""Reading and writing classic PCAP capture files (Ethernet link type only)."""

import os
import struct
from collections.abc import Iterator
from types import TracebackType
from typing import BinaryIO, Self

from netanalyzer.capture import CapturedPacket

MAGIC_MICROSECONDS = 0xA1B2C3D4
MAGIC_NANOSECONDS = 0xA1B23C4D
MAGIC_PCAPNG = bytes.fromhex("0a0d0d0a")
LINKTYPE_ETHERNET = 1
GLOBAL_HEADER_LEN = 24
RECORD_HEADER_LEN = 16
DEFAULT_SNAPLEN = 65535  # matches our capture buffer
MAX_PACKET_LEN = 262144  # largest captured length we will accept from a file


class PcapError(ValueError):
    """The file is not a valid, supported PCAP file."""


class PcapTruncatedError(PcapError):
    """The file ends in the middle of a record (an interrupted capture, for example)."""


def _detect_format(magic_bytes: bytes) -> tuple[str, bool]:
    """Return (struct byte-order prefix, timestamps are nanoseconds)."""
    for order in ("<", ">"):
        (magic,) = struct.unpack(f"{order}I", magic_bytes)
        if magic == MAGIC_MICROSECONDS:
            return order, False
        if magic == MAGIC_NANOSECONDS:
            return order, True
    if magic_bytes == MAGIC_PCAPNG:
        raise PcapError(
            "this is a pcapng file, which is not supported "
            "(save it as classic pcap: Wireshark > Save As > pcap)"
        )
    raise PcapError(f"not a pcap file: bad magic number {magic_bytes.hex()}")


class PcapReader:
    """Reads packets from an open binary file. The header is validated immediately."""

    def __init__(self, fileobj: BinaryIO) -> None:
        self._file = fileobj
        header = fileobj.read(GLOBAL_HEADER_LEN)
        if len(header) < GLOBAL_HEADER_LEN:
            raise PcapError(f"file too short for a pcap header: {len(header)} bytes")
        order, self.nanosecond = _detect_format(header[:4])
        major, _minor, _zone, _accuracy, self.snaplen, linktype = struct.unpack(
            f"{order}HHiIII", header[4:]
        )
        if major != 2:
            raise PcapError(f"unsupported pcap version {major}")
        if linktype != LINKTYPE_ETHERNET:
            raise PcapError(f"unsupported link type {linktype} (only Ethernet, 1, is supported)")
        self._record = struct.Struct(f"{order}IIII")
        self._fraction_divisor = 1e9 if self.nanosecond else 1e6

    def __iter__(self) -> Iterator[CapturedPacket]:
        number = 0
        while True:
            number += 1
            header = self._file.read(RECORD_HEADER_LEN)
            if not header:  # clean end of file, exactly on a record boundary
                return
            if len(header) < RECORD_HEADER_LEN:
                raise PcapTruncatedError(
                    f"capture file is truncated: it ends inside the header of packet {number}"
                )
            seconds, fraction, incl_len, orig_len = self._record.unpack(header)
            # Validate the length BEFORE using it to read anything.
            if incl_len > MAX_PACKET_LEN:
                raise PcapError(
                    f"packet {number} claims {incl_len} captured bytes "
                    f"(limit {MAX_PACKET_LEN}); file is corrupt"
                )
            if incl_len > orig_len:
                raise PcapError(
                    f"packet {number}: captured length {incl_len} exceeds "
                    f"original length {orig_len}"
                )
            data = self._file.read(incl_len)
            if len(data) < incl_len:
                raise PcapTruncatedError(
                    f"capture file is truncated: packet {number} should have {incl_len} bytes, "
                    f"only {len(data)} are present"
                )
            yield CapturedPacket(
                timestamp=seconds + fraction / self._fraction_divisor,
                interface="pcap",
                data=data,
            )

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


class PcapWriter:
    """Writes a little-endian, microsecond-resolution, Ethernet PCAP file."""

    _GLOBAL = struct.Struct("<IHHiIII")
    _RECORD = struct.Struct("<IIII")

    def __init__(self, fileobj: BinaryIO, snaplen: int = DEFAULT_SNAPLEN) -> None:
        self._file = fileobj
        self.snaplen = snaplen
        fileobj.write(
            self._GLOBAL.pack(MAGIC_MICROSECONDS, 2, 4, 0, 0, snaplen, LINKTYPE_ETHERNET)
        )
        fileobj.flush()

    def write(self, timestamp: float, data: bytes) -> None:
        if not 0 <= timestamp < 2**32:  # also false for NaN
            raise ValueError(f"timestamp {timestamp} does not fit in a pcap file")
        seconds = int(timestamp)
        micros = round((timestamp - seconds) * 1_000_000)
        if micros >= 1_000_000:  # rounding can reach a full second: carry it
            seconds += 1
            micros -= 1_000_000
        if seconds > 0xFFFFFFFF:
            raise ValueError(f"timestamp {timestamp} does not fit in a pcap file")
        stored = data[: self.snaplen]  # snaplen truncation; orig_len keeps the real size
        self._file.write(self._RECORD.pack(seconds, micros, len(stored), len(data)))
        self._file.write(stored)
        self._file.flush()

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


def open_pcap(path: str | os.PathLike[str]) -> PcapReader:
    """Open a PCAP file for reading. Raises PcapError or OSError."""
    fileobj = open(path, "rb")
    try:
        return PcapReader(fileobj)
    except BaseException:
        fileobj.close()
        raise


def create_pcap(path: str | os.PathLike[str], snaplen: int = DEFAULT_SNAPLEN) -> PcapWriter:
    """Create a new PCAP file (mode 0600). Refuses to overwrite an existing file."""
    try:
        # O_EXCL: fail if the path already exists (also blocks overwriting an input file)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise PcapError(f"refusing to overwrite existing file {os.fspath(path)!r}") from exc
    fileobj = os.fdopen(fd, "wb")
    try:
        return PcapWriter(fileobj, snaplen)
    except BaseException:
        fileobj.close()
        raise