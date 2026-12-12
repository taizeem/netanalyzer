"""IP protocol numbers (IPv4 'Protocol' / IPv6 'Next Header')."""

from enum import IntEnum


class IpProtocol(IntEnum):
    HOPOPT = 0
    ICMP = 1
    TCP = 6
    UDP = 17
    IPV6_ROUTE = 43
    IPV6_FRAG = 44
    ICMPV6 = 58
    IPV6_NONXT = 59
    IPV6_OPTS = 60


_NAMES: dict[int, str] = {
    IpProtocol.HOPOPT: "IPv6-HopByHop",
    IpProtocol.ICMP: "ICMP",
    IpProtocol.TCP: "TCP",
    IpProtocol.UDP: "UDP",
    IpProtocol.IPV6_ROUTE: "IPv6-Route",
    IpProtocol.IPV6_FRAG: "IPv6-Frag",
    IpProtocol.ICMPV6: "ICMPv6",
    IpProtocol.IPV6_NONXT: "IPv6-NoNxt",
    IpProtocol.IPV6_OPTS: "IPv6-Opts",
}


def protocol_name(number: int) -> str:
    return _NAMES.get(number, f"proto {number}")