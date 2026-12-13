"""Application protocol identification.

Evidence order: IP protocol number, then payload signatures, then port hints.
A port alone never gives a confirmed result.
"""

import re
import struct
from dataclasses import dataclass
from enum import Enum

MAX_DETAIL = 60


class Method(Enum):
    PROTOCOL_NUMBER = "protocol number"
    PAYLOAD = "payload"
    PORT_HINT = "port hint"


@dataclass(frozen=True)
class Identification:
    name: str
    method: Method
    detail: str = ""

    @property
    def verified(self) -> bool:
        return self.method is not Method.PORT_HINT

    @property
    def label(self) -> str:
        text = self.name if self.verified else f"{self.name}?"
        return f"{text} {self.detail}" if self.detail else text


def sanitize(data: bytes, limit: int = MAX_DETAIL) -> str:
    """Make untrusted bytes safe to print: printable ASCII only, truncated."""
    text = "".join(chr(b) if 32 <= b <= 126 else "." for b in data[:limit])
    return text + "..." if len(data) > limit else text


# ---------------------------------------------------------------- ICMP

_ICMP_TYPES = {
    0: "echo reply", 3: "destination unreachable", 5: "redirect",
    8: "echo request", 11: "time exceeded",
}
_ICMP_UNREACHABLE_CODES = {
    0: "net unreachable", 1: "host unreachable", 2: "protocol unreachable",
    3: "port unreachable", 4: "fragmentation needed",
}
_ICMPV6_TYPES = {
    1: "destination unreachable", 2: "packet too big", 3: "time exceeded",
    128: "echo request", 129: "echo reply", 133: "router solicitation",
    134: "router advertisement", 135: "neighbor solicitation",
    136: "neighbor advertisement",
}


def identify_icmp(payload: bytes, ipv6: bool = False) -> Identification:
    """ICMP is identified by the IP protocol number; the payload only adds detail."""
    name = "ICMPv6" if ipv6 else "ICMP"
    if len(payload) < 2:
        return Identification(name, Method.PROTOCOL_NUMBER, "truncated")
    kind, code = payload[0], payload[1]
    detail = (_ICMPV6_TYPES if ipv6 else _ICMP_TYPES).get(kind, f"type {kind}")
    if not ipv6 and kind == 3:
        detail += f" ({_ICMP_UNREACHABLE_CODES.get(code, f'code {code}')})"
    return Identification(name, Method.PROTOCOL_NUMBER, detail)


# ----------------------------------------------------------------- TLS

_TLS_CONTENT_TYPES = {
    20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData",
}
_TLS_HANDSHAKE_TYPES = {
    1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket", 8: "EncryptedExtensions",
    11: "Certificate", 12: "ServerKeyExchange", 13: "CertificateRequest",
    14: "ServerHelloDone", 15: "CertificateVerify", 16: "ClientKeyExchange", 20: "Finished",
}
_TLS_VERSIONS = {
    0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
    0x0303: "TLS 1.2", 0x0304: "TLS 1.3",
}
_TLS_MAX_RECORD = 16384 + 2048  # plaintext limit plus maximum encryption expansion


def identify_tls(payload: bytes) -> Identification | None:
    if len(payload) < 5:
        return None
    content_type, version, length = struct.unpack_from("!BHH", payload, 0)
    if content_type not in _TLS_CONTENT_TYPES or version not in _TLS_VERSIONS:
        return None
    if not 1 <= length <= _TLS_MAX_RECORD:
        return None
    # A record can span several TCP segments, so length may exceed what we hold.
    detail = _TLS_CONTENT_TYPES[content_type]
    if content_type == 22 and len(payload) > 5:
        handshake = _TLS_HANDSHAKE_TYPES.get(payload[5])
        if handshake:  # unknown means probably encrypted (e.g. TLS 1.2 Finished)
            detail += f" {handshake}"
    return Identification("TLS", Method.PAYLOAD, f"{detail} (record {_TLS_VERSIONS[version]})")


# ----------------------------------------------------------------- SSH

# SSH-protoversion-softwareversion [SP comments] CRLF   (RFC 4253: max 255 bytes)
_SSH_BANNER = re.compile(rb"^SSH-(\d\.\d{1,2})-([\x21-\x2c\x2e-\x7e]{1,200})( [\x20-\x7e]*)?\r?\n")


def identify_ssh(payload: bytes) -> Identification | None:
    match = _SSH_BANNER.match(payload[:255])
    if match is None:
        return None
    version, software = match.group(1).decode(), match.group(2).decode()
    return Identification("SSH", Method.PAYLOAD, f"banner SSH-{version}-{software}")


# ---------------------------------------------------------------- HTTP

_HTTP_REQUEST = re.compile(
    rb"^(GET|HEAD|POST|PUT|DELETE|CONNECT|OPTIONS|TRACE|PATCH) "
    rb"([^\x00-\x20\x7f]{1,2000}) HTTP/1\.[01]\r?\n"
)
_HTTP_RESPONSE = re.compile(rb"^HTTP/1\.[01] ([1-5]\d\d)(?: ([\x20-\x7e]*))?\r?\n")


def identify_http(payload: bytes) -> Identification | None:
    head = payload[:2100]
    request = _HTTP_REQUEST.match(head)
    if request is not None:
        method = request.group(1).decode("ascii")
        return Identification("HTTP", Method.PAYLOAD, f"{method} {sanitize(request.group(2))}")
    response = _HTTP_RESPONSE.match(head)
    if response is not None:
        detail = f"response {response.group(1).decode('ascii')}"
        reason = response.group(2)
        if reason:
            detail += f" {sanitize(reason)}"
        return Identification("HTTP", Method.PAYLOAD, detail)
    return None


# ----------------------------------------------------------------- FTP

_FTP_COMMANDS = {
    "USER", "PASS", "ACCT", "CWD", "CDUP", "QUIT", "PORT", "PASV", "EPRT", "EPSV",
    "TYPE", "MODE", "STRU", "RETR", "STOR", "APPE", "LIST", "NLST", "PWD", "MKD",
    "RMD", "DELE", "RNFR", "RNTO", "REST", "ABOR", "SYST", "FEAT", "OPTS", "HELP",
    "NOOP", "AUTH", "SIZE", "MDTM", "SITE",
}
_FTP_REPLY = re.compile(rb"^([1-5]\d\d)[ -]([\x20-\x7e]*)\r?\n")
_FTP_COMMAND = re.compile(rb"^([A-Za-z]{3,4})(?: [^\r\n]*)?\r?\n")


def identify_ftp(payload: bytes) -> Identification | None:
    """Match FTP control-channel text. Ambiguous on its own: SMTP replies look the
    same, so callers must also require port 21. Arguments are never shown."""
    head = payload[:512]
    reply = _FTP_REPLY.match(head)
    if reply is not None:
        text = f"reply {reply.group(1).decode('ascii')} {sanitize(reply.group(2))}"
        return Identification("FTP", Method.PAYLOAD, text.rstrip())
    command = _FTP_COMMAND.match(head)
    if command is not None:
        verb = command.group(1).decode("ascii").upper()
        if verb in _FTP_COMMANDS:
            return Identification("FTP", Method.PAYLOAD, f"command {verb}")
    return None


# ----------------------------------------------------------------- DNS

_DNS_HEADER = struct.Struct("!HHHHHH")
_DNS_TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
    28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY",
}
_DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
_DNS_CLASSES = {1, 3, 4, 254, 255}  # IN, CH, HS, NONE, ANY
_DNS_MIN_QUESTION = 5  # root label (1) + type (2) + class (2)
_DNS_MIN_RECORD = 11  # root name (1) + type, class, TTL, rdlength (10)


def _parse_question_name(message: bytes, offset: int) -> tuple[str, int] | None:
    """Read length-prefixed labels. Returns (name, offset after name), or None.

    Compression pointers (top two bits set) are rejected rather than followed,
    so this can never loop.
    """
    labels: list[bytes] = []
    total = 0
    i = offset
    while True:
        if i >= len(message):
            return None
        length = message[i]
        if length == 0:
            i += 1
            break
        if length & 0xC0:  # compression pointer or reserved label type
            return None
        if i + 1 + length > len(message):
            return None
        total += length + 1
        if total > 254:
            return None
        labels.append(message[i + 1 : i + 1 + length])
        i += 1 + length
    name = ".".join(sanitize(label, 63) for label in labels) or "."
    if len(name) > MAX_DETAIL:
        name = name[: MAX_DETAIL - 3] + "..."
    return name, i


def _identify_dns_message(message: bytes) -> Identification | None:
    if len(message) < _DNS_HEADER.size:
        return None
    _ident, flags, questions, answers, authority, additional = _DNS_HEADER.unpack_from(message, 0)
    opcode = (flags >> 11) & 0xF
    if flags & 0x0040 or opcode > 5 or opcode == 3:  # reserved Z bit, undefined opcodes
        return None
    if questions == 0:  # an all-zero buffer must not look like DNS
        return None
    records = answers + authority + additional
    if questions * _DNS_MIN_QUESTION + records * _DNS_MIN_RECORD > len(message) - _DNS_HEADER.size:
        return None  # the counts claim more data than the packet can hold
    parsed = _parse_question_name(message, _DNS_HEADER.size)
    if parsed is None:
        return None
    name, end = parsed
    if end + 4 > len(message):
        return None
    qtype, qclass = struct.unpack_from("!HH", message, end)
    if qclass not in _DNS_CLASSES:
        return None
    type_name = _DNS_TYPES.get(qtype, f"TYPE{qtype}")
    if flags & 0x8000:
        rcode = flags & 0xF
        rcode_name = _DNS_RCODES.get(rcode, f"RCODE{rcode}")
        detail = f"response {rcode_name} {type_name} {name} answers={answers}"
    else:
        detail = f"query {type_name} {name}"
    return Identification("DNS", Method.PAYLOAD, detail)


def identify_dns(payload: bytes) -> Identification | None:
    """DNS over UDP: the payload is the message."""
    return _identify_dns_message(payload)


def identify_dns_tcp(payload: bytes) -> Identification | None:
    """DNS over TCP: a 2-byte length prefix comes first."""
    if len(payload) < 2:
        return None
    (length,) = struct.unpack_from("!H", payload, 0)
    if length < _DNS_HEADER.size or length > len(payload) - 2:
        return None
    return _identify_dns_message(payload[2 : 2 + length])


# ---------------------------------------------------------------- DHCP

DHCP_MAGIC_COOKIE = bytes.fromhex("63825363")
_DHCP_COOKIE_OFFSET = 236  # fixed BOOTP header size
_DHCP_OPTIONS_OFFSET = _DHCP_COOKIE_OFFSET + 4
_DHCP_TYPES = {
    1: "Discover", 2: "Offer", 3: "Request", 4: "Decline",
    5: "Ack", 6: "Nak", 7: "Release", 8: "Inform",
}


def _dhcp_message_type(payload: bytes) -> int | None:
    """Walk the option list looking for option 53. Every step advances >= 1 byte."""
    i = _DHCP_OPTIONS_OFFSET
    while i < len(payload):
        code = payload[i]
        if code == 255:  # end
            return None
        if code == 0:  # pad: one byte, no length
            i += 1
            continue
        if i + 1 >= len(payload):
            return None
        length = payload[i + 1]
        if i + 2 + length > len(payload):
            return None
        if code == 53 and length == 1:
            return payload[i + 2]
        i += 2 + length
    return None


def identify_dhcp(payload: bytes) -> Identification | None:
    if len(payload) < _DHCP_OPTIONS_OFFSET:
        return None
    op, _htype, hlen = payload[0], payload[1], payload[2]
    if op not in (1, 2) or hlen > 16:  # chaddr is a 16-byte field
        return None
    if payload[_DHCP_COOKIE_OFFSET:_DHCP_OPTIONS_OFFSET] != DHCP_MAGIC_COOKIE:
        return None
    (xid,) = struct.unpack_from("!I", payload, 4)
    message_type = _dhcp_message_type(payload)
    if message_type is None:
        what = "no message type"
    else:
        what = _DHCP_TYPES.get(message_type, f"type {message_type}")
    return Identification("DHCP", Method.PAYLOAD, f"{what} xid=0x{xid:08x}")


# ---------------------------------------------------- top-level entry points

_TCP_HINTS = {21: "FTP", 22: "SSH", 53: "DNS", 80: "HTTP", 443: "TLS"}
_UDP_HINTS = {53: "DNS", 67: "DHCP", 68: "DHCP"}


def _port_hint(ports: tuple[int, int], hints: dict[int, str]) -> Identification | None:
    for port in ports:
        if port in hints:
            return Identification(hints[port], Method.PORT_HINT)
    return None


def identify_tcp(src_port: int, dst_port: int, payload: bytes) -> Identification | None:
    ports = (dst_port, src_port)
    if payload:
        # Strong, specific signatures work on any port.
        for sniffer in (identify_tls, identify_ssh, identify_http):
            result = sniffer(payload)
            if result is not None:
                return result
        # Weaker signatures only count when the port agrees.
        if 21 in ports:
            result = identify_ftp(payload)
            if result is not None:
                return result
        if 53 in ports:
            result = identify_dns_tcp(payload)
            if result is not None:
                return result
    return _port_hint(ports, _TCP_HINTS)


def identify_udp(src_port: int, dst_port: int, payload: bytes) -> Identification | None:
    ports = (dst_port, src_port)
    if payload:
        if 53 in ports:
            result = identify_dns(payload)
            if result is not None:
                return result
        if 67 in ports or 68 in ports:
            result = identify_dhcp(payload)
            if result is not None:
                return result
    return _port_hint(ports, _UDP_HINTS)