import random
import struct

import pytest

from netanalyzer.protocols import (
    DHCP_MAGIC_COOKIE,
    Identification,
    Method,
    identify_dhcp,
    identify_dns,
    identify_dns_tcp,
    identify_http,
    identify_icmp,
    identify_ssh,
    identify_tcp,
    identify_tls,
    identify_udp,
    sanitize,
)


# ------------------------------------------------------------ builders

def make_tls(content_type: int = 22, version: int = 0x0301,
             body: bytes = b"\x01" + bytes(50), length: int | None = None) -> bytes:
    if length is None:
        length = len(body)
    return struct.pack("!BHH", content_type, version, length) + body


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        if label:
            out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def make_dns(name: str = "example.com", qtype: int = 1, qclass: int = 1,
             response: bool = False, rcode: int = 0, an: int = 0,
             flags_override: int | None = None) -> bytes:
    flags = (0x8000 if response else 0) | 0x0100 | rcode
    if flags_override is not None:
        flags = flags_override
    header = struct.pack("!HHHHHH", 0x1234, flags, 1, an, 0, 0)
    question = encode_name(name) + struct.pack("!HH", qtype, qclass)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([93, 184, 216, 34])  # 16 bytes
    return header + question + answer * an


def make_dhcp(op: int = 1, msg_type: int = 1, xid: int = 0xDEADBEEF, hlen: int = 6,
              magic: bytes = DHCP_MAGIC_COOKIE, options: bytes | None = None) -> bytes:
    fixed = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        op, 1, hlen, 0, xid, 0, 0x8000,
        bytes(4), bytes(4), bytes(4), bytes(4), bytes(16), bytes(64), bytes(128),
    )
    assert len(fixed) == 236
    if options is None:
        options = bytes([53, 1, msg_type, 255])
    return fixed + magic + options


HTTP_REQUEST = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
SSH_BANNER = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"


# ------------------------------------------------------------ helpers

def test_sanitize_replaces_control_and_high_bytes() -> None:
    assert sanitize(b"a\x1b[31mb") == "a.[31mb"  # the escape byte cannot reach the terminal
    assert sanitize(b"\xff\x00") == ".."


def test_sanitize_truncates_long_input() -> None:
    assert sanitize(b"x" * 100) == "x" * 60 + "..."


def test_label_marks_unverified_hints() -> None:
    assert Identification("DNS", Method.PORT_HINT).label == "DNS?"
    assert Identification("TLS", Method.PAYLOAD, "Alert").label == "TLS Alert"


# ---------------------------------------------------------------- ICMP

def test_icmp_types() -> None:
    result = identify_icmp(bytes([8, 0, 0, 0]))
    assert (result.name, result.method, result.detail) == ("ICMP", Method.PROTOCOL_NUMBER, "echo request")
    assert identify_icmp(bytes([0, 0])).detail == "echo reply"
    assert identify_icmp(bytes([11, 0])).detail == "time exceeded"
    assert identify_icmp(bytes([250, 0])).detail == "type 250"


def test_icmp_destination_unreachable_codes() -> None:
    assert identify_icmp(bytes([3, 3, 0, 0])).detail == "destination unreachable (port unreachable)"
    assert identify_icmp(bytes([3, 99, 0, 0])).detail == "destination unreachable (code 99)"


def test_icmpv6_types_use_their_own_numbering() -> None:
    assert identify_icmp(bytes([128, 0]), ipv6=True).detail == "echo request"
    assert identify_icmp(bytes([135, 0]), ipv6=True).detail == "neighbor solicitation"
    assert identify_icmp(bytes([134, 0]), ipv6=True).detail == "router advertisement"
    assert identify_icmp(bytes([128, 0]), ipv6=True).name == "ICMPv6"


@pytest.mark.parametrize("payload", [b"", b"\x08"])
def test_truncated_icmp_is_still_icmp(payload: bytes) -> None:
    assert identify_icmp(payload).detail == "truncated"


# ----------------------------------------------------------------- TLS

def test_tls_client_hello() -> None:
    result = identify_tls(make_tls())
    assert result is not None
    assert (result.name, result.method) == ("TLS", Method.PAYLOAD)
    assert result.detail == "Handshake ClientHello (record TLS 1.0)"


def test_tls_other_record_types() -> None:
    server = identify_tls(make_tls(version=0x0303, body=b"\x02" + bytes(40)))
    assert server is not None and server.detail == "Handshake ServerHello (record TLS 1.2)"
    data = identify_tls(make_tls(23, 0x0303, bytes(30)))
    assert data is not None and data.detail == "ApplicationData (record TLS 1.2)"
    alert = identify_tls(make_tls(21, 0x0303, bytes(2)))
    assert alert is not None and alert.detail.startswith("Alert")


def test_encrypted_handshake_record_is_still_tls() -> None:
    result = identify_tls(make_tls(version=0x0303, body=b"\xaa" + bytes(40)))
    assert result is not None and result.detail == "Handshake (record TLS 1.2)"


def test_record_longer_than_the_segment_is_accepted() -> None:
    assert identify_tls(make_tls(length=16000, body=b"\x01" + bytes(100))) is not None


@pytest.mark.parametrize(
    "payload",
    [
        make_tls(content_type=25),  # unknown content type
        make_tls(version=0x0200),  # not an SSL/TLS version
        make_tls(version=0x0305),
        make_tls(length=0, body=b""),
        make_tls(length=18433, body=b"\x01"),  # larger than any legal record
    ],
)
def test_non_tls_is_rejected(payload: bytes) -> None:
    assert identify_tls(payload) is None


def test_tls_record_size_boundary() -> None:
    assert identify_tls(make_tls(length=18432, body=b"\x01")) is not None


def test_tls_short_prefixes_are_rejected() -> None:
    raw = make_tls()
    for length in range(5):
        assert identify_tls(raw[:length]) is None


# ----------------------------------------------------------------- SSH

def test_ssh_banner() -> None:
    result = identify_ssh(SSH_BANNER)
    assert result is not None
    assert (result.name, result.method) == ("SSH", Method.PAYLOAD)
    assert result.detail == "banner SSH-2.0-OpenSSH_9.6p1"


@pytest.mark.parametrize(
    "payload",
    [
        b"SSH-2.0\r\n",  # no software version
        b"SSH-2.0-OpenSSH",  # no line ending in this segment
        b"ssh-2.0-OpenSSH\r\n",  # case matters
        b"SSH-2.0-\x01\r\n",  # control byte in the software version
        b"SSH-2.0-Open\x00SSH\r\n",
        b"SSH-x.y-OpenSSH\r\n",
    ],
)
def test_non_ssh_is_rejected(payload: bytes) -> None:
    assert identify_ssh(payload) is None


# ---------------------------------------------------------------- HTTP

def test_http_request() -> None:
    result = identify_http(HTTP_REQUEST)
    assert result is not None
    assert (result.name, result.method, result.detail) == ("HTTP", Method.PAYLOAD, "GET /index.html")
    post = identify_http(b"POST /api HTTP/1.0\r\n\r\n")
    assert post is not None and post.detail == "POST /api"


def test_http_response() -> None:
    result = identify_http(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
    assert result is not None and result.detail == "response 404 Not Found"
    bare = identify_http(b"HTTP/1.1 204\r\n\r\n")
    assert bare is not None and bare.detail == "response 204"


def test_http_target_bytes_are_sanitized() -> None:
    result = identify_http(b"GET /\xff\xfe HTTP/1.1\r\n\r\n")
    assert result is not None and result.detail == "GET /.."


def test_http_long_target_is_truncated() -> None:
    result = identify_http(b"GET /" + b"a" * 99 + b" HTTP/1.1\r\n\r\n")
    assert result is not None
    assert result.detail.endswith("...") and len(result.detail) == len("GET ") + 60 + 3


@pytest.mark.parametrize(
    "payload",
    [
        b"GET /index.html\r\n",  # no HTTP version
        b"GOT / HTTP/1.1\r\n",  # not a method
        b"get / HTTP/1.1\r\n",  # methods are case-sensitive
        b"GET / HTTP/1.1",  # request line not finished in this segment
        b"HTTP/2 200\r\n",  # not HTTP/1.x
        b"HTTP/1.1 999 Nope\r\n",  # status code out of range
        b"GET /\x1b[2J HTTP/1.1\r\n",  # control bytes are not valid in a target
    ],
)
def test_non_http_is_rejected(payload: bytes) -> None:
    assert identify_http(payload) is None


# ----------------------------------------------------------------- FTP

def test_ftp_command_shows_only_the_verb() -> None:
    result = identify_tcp(40000, 21, b"USER anonymous\r\n")
    assert result is not None
    assert (result.name, result.method, result.detail) == ("FTP", Method.PAYLOAD, "command USER")


def test_ftp_password_is_never_displayed() -> None:
    result = identify_tcp(40000, 21, b"PASS hunter2\r\n")
    assert result is not None
    assert result.detail == "command PASS"
    assert "hunter2" not in result.label


def test_ftp_server_replies() -> None:
    greeting = identify_tcp(21, 40000, b"220 (vsFTPd 3.0.5)\r\n")
    assert greeting is not None and greeting.detail == "reply 220 (vsFTPd 3.0.5)"
    multi = identify_tcp(21, 40000, b"220-Welcome\r\n220 Ready\r\n")
    assert multi is not None and multi.detail == "reply 220 Welcome"


def test_ftp_signature_without_port_21_is_not_enough() -> None:
    # An SMTP greeting has exactly the same shape as an FTP reply.
    assert identify_tcp(25, 40000, b"220 mail.example.com ESMTP\r\n") is None


def test_ftp_port_with_unrecognized_payload_is_only_a_hint() -> None:
    for payload in (b"", b"\x00\x01\x02", b"HELLO world\r\n"):
        result = identify_tcp(40000, 21, payload)
        assert result is not None
        assert result.name == "FTP" and result.method is Method.PORT_HINT and not result.verified


# ----------------------------------------------------------------- DNS

def test_dns_query() -> None:
    result = identify_dns(make_dns())
    assert result is not None
    assert (result.name, result.method) == ("DNS", Method.PAYLOAD)
    assert result.detail == "query A example.com"


def test_dns_responses() -> None:
    ok = identify_dns(make_dns(response=True, an=2))
    assert ok is not None and ok.detail == "response NOERROR A example.com answers=2"
    nx = identify_dns(make_dns(response=True, rcode=3))
    assert nx is not None and nx.detail == "response NXDOMAIN A example.com answers=0"


def test_dns_record_types() -> None:
    aaaa = identify_dns(make_dns(qtype=28))
    assert aaaa is not None and aaaa.detail == "query AAAA example.com"
    odd = identify_dns(make_dns(qtype=9999))
    assert odd is not None and odd.detail == "query TYPE9999 example.com"


def test_dns_name_is_sanitized() -> None:
    result = identify_dns(make_dns(name="a\x1bb.com"))
    assert result is not None
    assert "\x1b" not in result.detail
    assert result.detail == "query A a.b.com"


def test_all_zero_buffer_is_not_dns() -> None:
    assert identify_dns(bytes(40)) is None


def test_dns_counts_that_cannot_fit_are_rejected() -> None:
    raw = bytearray(make_dns())
    raw[6:8] = (60000).to_bytes(2, "big")  # claims 60000 answers
    assert identify_dns(bytes(raw)) is None


def test_dns_every_truncation_is_rejected_without_crashing() -> None:
    raw = make_dns()  # 12 header + 13 name + 4 type/class = 29 bytes
    for length in range(len(raw)):
        assert identify_dns(raw[:length]) is None
    assert identify_dns(raw) is not None


@pytest.mark.parametrize(
    "question",
    [
        b"\xc0\x0c\x00\x01\x00\x01",  # compression pointer where a name should start
        b"\x40abc\x00\x00\x01\x00\x01",  # label length 64: reserved bits set
        b"\x05ab\x00\x01\x00\x01",  # label claims 5 bytes, fewer exist
    ],
)
def test_malformed_question_names_are_rejected(question: bytes) -> None:
    header = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    assert identify_dns(header + question) is None


@pytest.mark.parametrize("flags", [0x0040, 0x1800 | 0x0100])  # reserved Z bit; opcode 3
def test_invalid_dns_flags_are_rejected(flags: int) -> None:
    assert identify_dns(make_dns(flags_override=flags)) is None


def test_unknown_dns_class_is_rejected() -> None:
    assert identify_dns(make_dns(qclass=77)) is None


def test_dns_over_tcp_uses_a_length_prefix() -> None:
    message = make_dns()
    result = identify_dns_tcp(struct.pack("!H", len(message)) + message)
    assert result is not None and result.detail == "query A example.com"
    assert identify_dns_tcp(struct.pack("!H", 5000) + message) is None  # prefix lies
    assert identify_dns_tcp(b"\x00") is None


# ---------------------------------------------------------------- DHCP

@pytest.mark.parametrize(
    ("number", "name"),
    [(1, "Discover"), (2, "Offer"), (3, "Request"), (4, "Decline"),
     (5, "Ack"), (6, "Nak"), (7, "Release"), (8, "Inform"), (99, "type 99")],
)
def test_dhcp_message_types(number: int, name: str) -> None:
    result = identify_dhcp(make_dhcp(msg_type=number))
    assert result is not None
    assert (result.name, result.method) == ("DHCP", Method.PAYLOAD)
    assert result.detail == f"{name} xid=0xdeadbeef"


def test_dhcp_message_type_after_padding_and_other_options() -> None:
    options = bytes([0, 0, 12, 3, 65, 66, 67, 53, 1, 5, 255])  # pad, pad, hostname, Ack, end
    result = identify_dhcp(make_dhcp(op=2, options=options))
    assert result is not None and result.detail.startswith("Ack")


@pytest.mark.parametrize(
    "options", [b"\xff", b"", bytes([53]), bytes([12, 200, 1]), bytes([53, 2, 1, 1])]
)
def test_dhcp_without_a_usable_message_type_is_still_dhcp(options: bytes) -> None:
    result = identify_dhcp(make_dhcp(options=options))
    assert result is not None and result.detail.startswith("no message type")


def test_dhcp_rejections() -> None:
    assert identify_dhcp(make_dhcp(magic=bytes(4))) is None  # wrong magic cookie
    assert identify_dhcp(make_dhcp(op=3)) is None
    assert identify_dhcp(make_dhcp(hlen=17)) is None  # chaddr holds at most 16 bytes


def test_dhcp_every_truncation_below_the_cookie_is_rejected() -> None:
    raw = make_dhcp()
    for length in range(240):
        assert identify_dhcp(raw[:length]) is None


def test_random_dhcp_options_always_terminate() -> None:
    # If the option walker could loop forever, this test would hang instead of finishing.
    rng = random.Random(555)
    for _ in range(3000):
        identify_dhcp(make_dhcp(options=rng.randbytes(rng.randint(0, 60))))


# ------------------------------------------------- port logic (TCP and UDP)

def test_port_hints_are_unverified() -> None:
    for port, name in [(80, "HTTP"), (443, "TLS"), (22, "SSH"), (21, "FTP")]:
        result = identify_tcp(50000, port, b"")
        assert result is not None
        assert result.name == name and result.method is Method.PORT_HINT
        assert result.label == f"{name}?"
    assert identify_tcp(50000, 50001, b"") is None


def test_payload_beats_port() -> None:
    http_on_tls_port = identify_tcp(50000, 443, b"GET / HTTP/1.1\r\n\r\n")
    assert http_on_tls_port is not None and http_on_tls_port.name == "HTTP" and http_on_tls_port.verified
    tls_on_ssh_port = identify_tcp(50000, 22, make_tls())
    assert tls_on_ssh_port is not None and tls_on_ssh_port.name == "TLS"


def test_strong_signatures_work_on_any_port() -> None:
    http = identify_tcp(50000, 8081, HTTP_REQUEST)
    assert http is not None and http.name == "HTTP" and http.verified
    ssh = identify_tcp(2222, 50000, SSH_BANNER)
    assert ssh is not None and ssh.name == "SSH" and ssh.verified
    tls = identify_tcp(50000, 8443, make_tls())
    assert tls is not None and tls.name == "TLS" and tls.verified


def test_port_80_with_non_http_payload_stays_a_hint() -> None:
    result = identify_tcp(50000, 80, b"\x00\x01binary")
    assert result is not None and result.name == "HTTP" and not result.verified


def test_dns_over_tcp_needs_port_53() -> None:
    message = make_dns()
    framed = struct.pack("!H", len(message)) + message
    result = identify_tcp(50000, 53, framed)
    assert result is not None and result.verified and result.name == "DNS"
    assert identify_tcp(50000, 9999, framed) is None


def test_udp_dns_and_dhcp() -> None:
    query = identify_udp(40000, 53, make_dns())
    assert query is not None and query.verified and query.detail == "query A example.com"
    reply = identify_udp(53, 40000, make_dns(response=True, an=1))
    assert reply is not None and reply.detail.startswith("response NOERROR")
    dhcp = identify_udp(68, 67, make_dhcp())
    assert dhcp is not None and dhcp.name == "DHCP" and dhcp.detail.startswith("Discover")


def test_udp_hints_and_unknown_ports() -> None:
    junk = identify_udp(40000, 53, b"junk")
    assert junk is not None and junk.name == "DNS" and not junk.verified
    assert identify_udp(68, 67, b"") is not None
    assert identify_udp(40000, 9999, make_dns()) is None  # DNS on a non-DNS port: a known limitation
    assert identify_udp(40000, 9999, make_dhcp()) is None


def test_mutated_samples_never_crash_and_always_print_safely() -> None:
    rng = random.Random(2024)
    samples = [
        make_dns(), make_dns(response=True, an=2), make_dhcp(), make_tls(),
        HTTP_REQUEST, b"HTTP/1.1 200 OK\r\n\r\n", SSH_BANNER, b"220 (vsFTPd)\r\n",
        b"USER bob\r\n",
    ]
    ports = [21, 22, 53, 67, 68, 80, 443, 40000]
    identified = 0
    for _ in range(4000):
        data = bytearray(rng.choice(samples))
        for _ in range(rng.randint(0, 3)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        mutated = bytes(data[: rng.randint(0, len(data))])
        src, dst = rng.choice(ports), rng.choice(ports)
        for result in (identify_tcp(src, dst, mutated), identify_udp(src, dst, mutated)):
            if result is not None:
                identified += 1
                assert result.label.isascii() and result.label.isprintable()
    assert identified > 0