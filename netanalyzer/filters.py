"""A small packet filter language: tokenizer, recursive-descent parser, predicates.

Grammar, from loosest to tightest binding:
    or_expr  := and_expr { "or" and_expr }
    and_expr := not_expr { "and" not_expr }
    not_expr := "not" not_expr | "(" or_expr ")" | term
    term     := WORD | KEY "=" VALUE
"""

import ipaddress
import re
from collections.abc import Callable

from netanalyzer.ethernet import EtherType
from netanalyzer.ipproto import IpProtocol
from netanalyzer.packetinfo import PacketInfo
from netanalyzer.tcp import TcpFlags

Predicate = Callable[[PacketInfo], bool]
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address

MAX_DEPTH = 32  # bounds recursion for nested parentheses and chained "not"
_TOKEN = re.compile(r"\(|\)|[^\s()]+")  # a parenthesis, or a run of non-space, non-paren characters
_KEYWORDS = frozenset({"and", "or", "not"})


class FilterError(ValueError):
    """The filter expression is invalid."""


# ------------------------------------------------ building blocks
# Each helper is its own function so its arguments are fixed per call; building
# these inside a loop with bare lambdas would capture the loop variable late.

def _either(left: Predicate, right: Predicate) -> Predicate:
    return lambda p: left(p) or right(p)


def _both(left: Predicate, right: Predicate) -> Predicate:
    return lambda p: left(p) and right(p)


def _negate(inner: Predicate) -> Predicate:
    return lambda p: not inner(p)


def _ethertype_is(*types: int) -> Predicate:
    return lambda p: p.ethertype in types


def _ip_protocol_is(number: int, ethertype: int | None = None) -> Predicate:
    def match(p: PacketInfo) -> bool:
        return p.ip_protocol == number and (ethertype is None or p.ethertype == ethertype)

    return match


def _app_is(name: str) -> Predicate:
    return lambda p: p.app_protocol == name


_WORDS: dict[str, Predicate] = {
    "ip": _ethertype_is(EtherType.IPV4, EtherType.IPV6),
    "ip4": _ethertype_is(EtherType.IPV4),
    "ipv4": _ethertype_is(EtherType.IPV4),
    "ip6": _ethertype_is(EtherType.IPV6),
    "ipv6": _ethertype_is(EtherType.IPV6),
    "arp": _ethertype_is(EtherType.ARP),
    "tcp": _ip_protocol_is(IpProtocol.TCP),
    "udp": _ip_protocol_is(IpProtocol.UDP),
    "icmp": _ip_protocol_is(IpProtocol.ICMP, EtherType.IPV4),
    "icmp6": _ip_protocol_is(IpProtocol.ICMPV6, EtherType.IPV6),
    "icmpv6": _ip_protocol_is(IpProtocol.ICMPV6, EtherType.IPV6),
    **{name: _app_is(name) for name in ("http", "tls", "ssh", "ftp", "dns", "dhcp")},
}

_FLAG_NAMES = {flag.name.lower(): flag for flag in TcpFlags if flag.name}


# ------------------------------------------------ key=value terms

def _parse_network(value: str) -> IPNetwork:
    try:
        return ipaddress.ip_network(value, strict=True)  # "10.0.0.1" becomes a /32
    except ValueError as exc:
        raise FilterError(f"invalid address or network {value!r}: {exc}") from exc


def _parse_port(value: str) -> int:
    if not (value.isascii() and value.isdigit()):
        raise FilterError(f"invalid port {value!r}")
    port = int(value)
    if port > 65535:
        raise FilterError(f"port {port} is out of range (0-65535)")
    return port


def _parse_flags(value: str) -> TcpFlags:
    mask = TcpFlags(0)
    for name in value.split(","):
        flag = _FLAG_NAMES.get(name)
        if flag is None:
            raise FilterError(f"unknown TCP flag {name!r} (known: {', '.join(_FLAG_NAMES)})")
        mask |= flag
    return mask


def _in_network(address: IPAddr | None, network: IPNetwork) -> bool:
    return address is not None and address in network  # a v4 address is never in a v6 network


def _address_filter(key: str, network: IPNetwork) -> Predicate:
    if key == "src":
        return lambda p: _in_network(p.src_ip, network)
    if key == "dst":
        return lambda p: _in_network(p.dst_ip, network)
    return lambda p: _in_network(p.src_ip, network) or _in_network(p.dst_ip, network)


def _port_filter(key: str, port: int) -> Predicate:
    if key == "sport":
        return lambda p: p.src_port == port
    if key == "dport":
        return lambda p: p.dst_port == port
    return lambda p: p.src_port == port or p.dst_port == port


def _flags_filter(mask: TcpFlags) -> Predicate:
    return lambda p: p.tcp_flags is not None and (p.tcp_flags & mask) == mask


def _proto_filter(value: str) -> Predicate:
    if value in _WORDS:
        return _WORDS[value]
    if value.isascii() and value.isdigit() and int(value) <= 255:
        return _ip_protocol_is(int(value))
    raise FilterError(f"unknown protocol {value!r}")


def _keyed_term(key: str, value: str) -> Predicate:
    if key in ("src", "dst", "host"):
        return _address_filter(key, _parse_network(value))
    if key in ("sport", "dport", "port"):
        return _port_filter(key, _parse_port(value))
    if key == "flags":
        return _flags_filter(_parse_flags(value))
    if key == "proto":
        return _proto_filter(value)
    raise FilterError(
        f"unknown filter key {key!r} (known: src, dst, host, sport, dport, port, flags, proto)"
    )


def _term(token: str) -> Predicate:
    if "!=" in token:
        raise FilterError(f"'!=' is not supported in {token!r}; write 'not key=value' instead")
    if "=" in token:
        key, _, value = token.partition("=")
        if not value:
            raise FilterError(f"missing value in {token!r}")
        return _keyed_term(key, value)
    if token in _WORDS:
        return _WORDS[token]
    raise FilterError(f"unknown filter term {token!r}")


# ------------------------------------------------ recursive-descent parser

class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self._tokens = tokens
        self._pos = 0
        self._depth = 0

    def _peek(self) -> str | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _advance(self) -> str:
        token = self._peek()
        if token is None:
            raise FilterError("unexpected end of filter")
        self._pos += 1
        return token

    def _enter(self) -> None:
        self._depth += 1
        if self._depth > MAX_DEPTH:
            raise FilterError(f"filter is nested too deeply (limit {MAX_DEPTH})")

    def parse(self) -> Predicate:
        result = self._or()
        leftover = self._peek()
        if leftover == ")":
            raise FilterError("unexpected ')'")
        if leftover is not None:
            raise FilterError(f"unexpected {leftover!r} (missing 'and' or 'or'?)")
        return result

    def _or(self) -> Predicate:
        left = self._and()
        while self._peek() == "or":
            self._advance()
            left = _either(left, self._and())
        return left

    def _and(self) -> Predicate:
        left = self._not()
        while self._peek() == "and":
            self._advance()
            left = _both(left, self._not())
        return left

    def _not(self) -> Predicate:
        if self._peek() == "not":
            self._advance()
            self._enter()
            inner = self._not()
            self._depth -= 1
            return _negate(inner)
        return self._primary()

    def _primary(self) -> Predicate:
        token = self._advance()
        if token == "(":
            self._enter()
            inner = self._or()
            if self._peek() != ")":
                raise FilterError("missing closing ')'")
            self._advance()
            self._depth -= 1
            return inner
        if token == ")":
            raise FilterError("unexpected ')'")
        if token in _KEYWORDS:
            raise FilterError(f"expected a term, found {token!r}")
        return _term(token)


def compile_filter(text: str) -> Predicate:
    """Turn filter text into a function PacketInfo -> bool. Raises FilterError."""
    tokens = _TOKEN.findall(text.lower())
    if not tokens:
        raise FilterError("empty filter")
    return _Parser(tokens).parse()