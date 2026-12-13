import random

import pytest

from netanalyzer.filters import MAX_DEPTH, FilterError, compile_filter
from netanalyzer.packetinfo import PacketInfo, extract_info
from tests.frames import arp_frame, icmp_frame, tcp6_frame, tcp_frame, udp_frame
from tests.test_protocols import make_dns

# One packet of each interesting kind. Addresses: 192.168.1.10 is the client, 192.168.1.1 the server.
PACKETS: dict[str, PacketInfo] = {
    "syn": extract_info(tcp_frame(flags=0x02)),  # .10:51514 -> .1:443
    "synack": extract_info(tcp_frame(src="192.168.1.1", dst="192.168.1.10",
                                     sport=443, dport=51514, flags=0x12)),
    "http": extract_info(tcp_frame(dport=8081, flags=0x18, payload=b"GET / HTTP/1.1\r\n\r\n")),
    "dns": extract_info(udp_frame(payload=make_dns())),  # .10:40000 -> .1:53
    "ping": extract_info(icmp_frame()),
    "arp": extract_info(arp_frame()),  # sender .10, target .1
    "tcp6": extract_info(tcp6_frame(sport=40001, dport=80)),  # flags SYN
}


def selected(expression: str) -> set[str]:
    packet_filter = compile_filter(expression)
    return {name for name, info in PACKETS.items() if packet_filter(info)}


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        # protocol words
        ("tcp", {"syn", "synack", "http", "tcp6"}),
        ("udp", {"dns"}),
        ("icmp", {"ping"}),
        ("icmp6", set()),
        ("arp", {"arp"}),
        ("ip", {"syn", "synack", "http", "dns", "ping", "tcp6"}),
        ("ip4", {"syn", "synack", "http", "dns", "ping"}),
        ("ipv6", {"tcp6"}),
        ("proto=tcp", {"syn", "synack", "http", "tcp6"}),
        ("proto=1", {"ping"}),
        ("proto=6", {"syn", "synack", "http", "tcp6"}),
        ("proto=arp", {"arp"}),
        # application protocols: verified by payload only
        ("http", {"http"}),
        ("dns", {"dns"}),
        ("tls", set()),  # the SYN to port 443 is only a hint
        # addresses
        ("src=192.168.1.10", {"syn", "http", "dns", "ping", "arp"}),
        ("dst=192.168.1.1", {"syn", "http", "dns", "ping", "arp"}),
        ("host=192.168.1.1", {"syn", "synack", "http", "dns", "ping", "arp"}),
        ("src=192.168.1.0/24", {"syn", "synack", "http", "dns", "ping", "arp"}),
        ("src=10.0.0.0/8", set()),
        ("src=2001:db8::1", {"tcp6"}),
        ("dst=2001:db8::/32", {"tcp6"}),
        # ports
        ("sport=443", {"synack"}),
        ("dport=443", {"syn"}),
        ("port=443", {"syn", "synack"}),
        ("port=40000", {"dns"}),
        ("dport=80", {"tcp6"}),
        ("dport=8081", {"http"}),
        # TCP flags: all listed flags must be set
        ("flags=syn", {"syn", "synack", "tcp6"}),
        ("flags=SYN", {"syn", "synack", "tcp6"}),
        ("flags=syn,ack", {"synack"}),
        ("flags=ack", {"synack", "http"}),
        ("flags=psh,ack", {"http"}),
        ("flags=fin", set()),
        ("flags=syn and not flags=ack", {"syn", "tcp6"}),
        # boolean logic and precedence
        ("tcp and dport=443", {"syn"}),
        ("tcp or udp", {"syn", "synack", "http", "tcp6", "dns"}),
        ("not tcp", {"dns", "ping", "arp"}),
        ("NOT TCP", {"dns", "ping", "arp"}),
        ("not (tcp or udp)", {"ping", "arp"}),
        ("tcp and not flags=ack", {"syn", "tcp6"}),
        ("udp or tcp and dport=443", {"dns", "syn"}),  # and binds tighter than or
        ("(udp or tcp) and dport=443", {"syn"}),  # parentheses override that
        ("src=192.168.1.10 and tcp and dport=443", {"syn"}),
        ("arp or icmp or udp or tcp", {"arp", "ping", "dns", "syn", "synack", "http", "tcp6"}),
        # missing data never matches, but 'not' inverts that: ARP has no ports
        ("not dport=443", {"synack", "http", "dns", "ping", "arp", "tcp6"}),
        # whitespace and parentheses
        ("  tcp  ", {"syn", "synack", "http", "tcp6"}),
        ("(tcp)", {"syn", "synack", "http", "tcp6"}),
        ("((tcp))", {"syn", "synack", "http", "tcp6"}),
        ("tcp and(dport=443)", {"syn"}),
    ],
)
def test_filter_selects_the_expected_packets(expression: str, expected: set[str]) -> None:
    assert selected(expression) == expected


def test_malformed_frames_only_match_what_they_still_prove() -> None:
    empty = PacketInfo()
    assert compile_filter("not tcp")(empty)
    assert not compile_filter("tcp")(empty)
    assert not compile_filter("ip")(empty)
    claims_ipv4 = extract_info(b"\xff" * 6 + b"\x00" * 6 + b"\x08\x00" + b"\x45\x00")
    assert compile_filter("ip")(claims_ipv4)
    assert not compile_filter("tcp")(claims_ipv4)


@pytest.mark.parametrize(
    "expression",
    [
        "", "   ", "foo", "tcp and", "and tcp", "tcp or or udp", "tcp udp",
        "(tcp", "tcp)", "()", "not", "tcp && udp",
        "src=", "=1.2.3.4", "src=notanip", "src=999.1.1.1", "src=192.168.1.5/24",
        "sport=70000", "sport=-1", "sport=abc", "dport=\u00b2", "dport=", "port=1.5",
        "flags=bogus", "flags=syn,", "flags=", "proto=xyz", "proto=300", "color=red",
        "src!=1.2.3.4",
    ],
)
def test_invalid_filters_raise_filter_error(expression: str) -> None:
    with pytest.raises(FilterError):
        compile_filter(expression)


def test_error_messages_point_at_the_problem() -> None:
    with pytest.raises(FilterError, match="notanip"):
        compile_filter("src=notanip")
    with pytest.raises(FilterError, match="not key=value"):
        compile_filter("src!=1.2.3.4")
    with pytest.raises(FilterError, match="and' or 'or"):
        compile_filter("tcp udp")


def test_deeply_nested_filters_are_rejected_instead_of_recursing_forever() -> None:
    with pytest.raises(FilterError, match="nested too deeply"):
        compile_filter("(" * 100 + "tcp" + ")" * 100)
    with pytest.raises(FilterError, match="nested too deeply"):
        compile_filter("not " * 100 + "tcp")
    assert compile_filter("(" * 10 + "tcp" + ")" * 10)(PACKETS["syn"])
    assert MAX_DEPTH >= 30
    assert compile_filter("not " * 30 + "tcp")(PACKETS["syn"])  # an even number of nots cancels out


def test_one_compiled_filter_can_be_reused_for_many_packets() -> None:
    packet_filter = compile_filter("tcp and flags=syn")
    results = [packet_filter(info) for info in PACKETS.values()] * 2
    assert results == [packet_filter(info) for info in PACKETS.values()] * 2


def test_random_token_soup_never_raises_anything_but_filter_error() -> None:
    rng = random.Random(777)
    vocabulary = [
        "tcp", "udp", "and", "or", "not", "(", ")", "src=192.168.1.10", "dport=443",
        "flags=syn", "dns", "port=53", "bogus", "src=", "::", "proto=6", "host=10.0.0.0/8",
    ]
    compiled = 0
    for _ in range(5000):
        text = " ".join(rng.choice(vocabulary) for _ in range(rng.randint(0, 8)))
        try:
            packet_filter = compile_filter(text)
        except FilterError:
            continue
        compiled += 1
        for info in PACKETS.values():
            assert isinstance(packet_filter(info), bool)
    assert compiled > 0  # the fuzzer must actually reach the success path