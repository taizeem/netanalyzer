"""TCP segment parser."""

import struct
from dataclasses import dataclass
from enum import IntFlag

TCP_MIN_HEADER_LEN = 20

# src port, dst port, seq, ack, data offset (+NS bit), flags byte, window, checksum, urgent
_HEADER = struct.Struct("!HHIIBBHHH")
assert _HEADER.size == TCP_MIN_HEADER_LEN


class TcpError(ValueError):
    """The bytes are not a valid TCP segment."""


class TcpFlags(IntFlag):
    FIN = 0x001
    SYN = 0x002
    RST = 0x004
    PSH = 0x008
    ACK = 0x010
    URG = 0x020
    ECE = 0x040
    CWR = 0x080
    NS = 0x100


# Human-friendly order: handshake flags first, so "SYN,ACK" not "ACK,SYN"
_DISPLAY_ORDER = (
    TcpFlags.SYN, TcpFlags.FIN, TcpFlags.RST, TcpFlags.PSH, TcpFlags.ACK,
    TcpFlags.URG, TcpFlags.ECE, TcpFlags.CWR, TcpFlags.NS,
)

_OPTION_NAMES = {2: "MSS", 3: "WS", 4: "SACK_PERM", 5: "SACK", 8: "TS"}


@dataclass(frozen=True)
class TcpOption:
    kind: int
    data: bytes  # option payload, without the kind and length bytes

    def __str__(self) -> str:
        if self.kind == 2 and len(self.data) == 2:
            return f"MSS={int.from_bytes(self.data, 'big')}"
        if self.kind == 3 and len(self.data) == 1:
            return f"WS={self.data[0]}"
        return _OPTION_NAMES.get(self.kind, f"kind{self.kind}")


@dataclass(frozen=True)
class TcpSegment:
    src_port: int
    dst_port: int
    seq: int
    ack: int
    data_offset: int  # header length in 32-bit words
    flags: TcpFlags
    window: int  # raw value; not scaled by the window-scale option
    checksum: int
    urgent_pointer: int
    options: bytes  # raw; see parse_tcp_options
    payload: bytes

    @property
    def header_len(self) -> int:
        return self.data_offset * 4

    @property
    def flag_names(self) -> list[str]:
        return [str(flag.name) for flag in _DISPLAY_ORDER if self.flags & flag]

    @property
    def flag_string(self) -> str:
        return ",".join(self.flag_names) or "none"


def parse_tcp(data: bytes) -> TcpSegment:
    """Parse a TCP header. Raises TcpError on anything malformed.

    TCP has no length field: everything after the header is payload, so the
    caller must pass exactly the IP payload (already trimmed by the IP layer).
    """
    if len(data) < TCP_MIN_HEADER_LEN:
        raise TcpError(f"too short: {len(data)} bytes, need at least {TCP_MIN_HEADER_LEN}")

    (src_port, dst_port, seq, ack, offset_byte, flags_byte,
     window, checksum, urgent) = _HEADER.unpack_from(data, 0)

    data_offset = offset_byte >> 4  # high nibble
    if data_offset < 5:
        raise TcpError(f"invalid data offset {data_offset} (minimum is 5)")

    header_len = data_offset * 4  # safe now: 20..60
    if header_len > len(data):
        raise TcpError(f"header truncated: data offset says {header_len} bytes, have {len(data)}")

    # NS is the lowest bit of byte 12; the other eight flags are byte 13
    flags = TcpFlags(((offset_byte & 0x01) << 8) | flags_byte)

    return TcpSegment(
        src_port=src_port,
        dst_port=dst_port,
        seq=seq,
        ack=ack,
        data_offset=data_offset,
        flags=flags,
        window=window,
        checksum=checksum,
        urgent_pointer=urgent,
        options=data[TCP_MIN_HEADER_LEN:header_len],
        payload=data[header_len:],
    )


def parse_tcp_options(options: bytes) -> list[TcpOption]:
    """Decode the options area. NOP and end-of-list padding are not returned.

    Raises TcpError if an option's length byte is missing, impossibly small,
    or runs past the end of the area.
    """
    result: list[TcpOption] = []
    i = 0
    while i < len(options):
        kind = options[i]
        if kind == 0:  # End of option list: the rest is padding
            break
        if kind == 1:  # NOP: exactly one byte, no length field
            i += 1
            continue
        if i + 1 >= len(options):
            raise TcpError(f"option kind {kind} is missing its length byte")
        length = options[i + 1]  # counts kind + length + data
        if length < 2:
            raise TcpError(f"option kind {kind} has invalid length {length}")
        if i + length > len(options):
            raise TcpError(f"option kind {kind} length {length} runs past the end of the options")
        result.append(TcpOption(kind=kind, data=options[i + 2 : i + length]))
        i += length  # always advances by at least 2, so the loop must terminate
    return result