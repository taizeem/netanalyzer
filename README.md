# netanalyzer

A command-line network packet analyzer built from scratch in Python, inspired by Wireshark.
It captures raw frames from a Linux interface (or reads a pcap file), decodes them layer by
layer with hand-written parsers (Ethernet, ARP, IPv4, IPv6, TCP, UDP), identifies application
protocols, and prints a packet table with optional statistics.

It was built to learn how packet analyzers work internally. Packet parsing uses only the
standard library (`socket`, `struct`, `ipaddress`). Rich is used for terminal presentation only.
Scapy is a dev-only dependency used to cross-check the parsers in tests.

> Only capture traffic on networks and devices you own or are explicitly authorized to monitor.
> Captures contain sensitive data (passwords, cookies, DNS history). Treat them accordingly.

## Requirements
- Linux (uses `AF_PACKET` raw sockets), Python 3.11 or newer, and [uv](https://docs.astral.sh/uv/)
- Root or the `CAP_NET_RAW` capability for live capture (not needed for `-r`, `--list-interfaces`, or tests)

## Installation

    git clone https://github.com/taizeem/netanalyzer netanalyzer && cd netanalyzer
    uv sync            # creates .venv and installs dependencies (including dev tools)
    uv run pytest      # run the test suite

## Permissions
Raw packet sockets need `CAP_NET_RAW`, because they see every user's traffic and can forge packets.
Run `uv sync` as your normal user, then run the analyzer with `sudo` using the virtualenv's Python:

    sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m netanalyzer -i eth0

`PYTHONDONTWRITEBYTECODE=1` stops root from leaving root-owned `__pycache__` files in the project.
Avoid `setcap` on a shared interpreter: every script run by it could then sniff. Files written with
`-w` are created by root; run `sudo chown $USER file.pcap` afterwards. A failed permission check
prints a clear error and exits with code 1.

## Usage
(Prefix live captures with the `sudo ...` command shown above.)

    uv run python -m netanalyzer --list-interfaces
    ... -m netanalyzer -i eth0 -c 20                        # first 20 packets
    ... -m netanalyzer -i eth0 --filter "tcp and dport=443"
    ... -m netanalyzer -i eth0 --stats                      # statistics after Ctrl+C
    ... -m netanalyzer -i eth0 -c 100 -w capture.pcap       # save (never overwrites)
    uv run python -m netanalyzer -r capture.pcap --filter "host=10.0.0.5" --stats
    uv run python -m netanalyzer -r in.pcap --filter "flags=syn" -w syns.pcap   # extract a subset
    ... -m netanalyzer -i lo -v --hex                       # link-layer line and hex per packet

| Option | Meaning |
|---|---|
| `-i`, `--interface` | Interface to capture on (default: all interfaces) |
| `-c`, `--count` | Stop after N packets that match the filter |
| `-f`, `--filter` | Display filter (see below); validated before capture starts |
| `-w`, `--write` | Save matching packets to a new pcap file (mode 0600, never overwrites) |
| `-r`, `--read` | Analyze a pcap file instead of capturing (no root) |
| `--stats` | Totals, packets per protocol, top sources and destinations |
| `-v`, `--verbose` | Also print interface, MAC addresses and EtherType |
| `--hex` | Hex dump (first 128 bytes) of each packet |
| `--list-interfaces` | List interfaces and exit |

Columns: packet number (capture index, so filtering leaves gaps), time, source and destination
(with ports; MAC addresses for frames without IP), protocol, length, info. A trailing `?` in the
info (e.g. `=> TLS?`) means the protocol was guessed from the port alone and is not counted in
statistics.

Exit codes: 0 normal end (also Ctrl+C, SIGTERM, truncated pcap, closed pipe), 1 runtime error,
2 usage error.

## Filter language

    tcp  udp  icmp  icmp6  arp  ip  ip4  ip6                     protocol / EtherType
    http  tls  ssh  ftp  dns  dhcp                              verified by payload, not by port
    src=ADDR[/LEN]  dst=ADDR[/LEN]  host=ADDR[/LEN]             IPv4 or IPv6, optional CIDR
    sport=N  dport=N  port=N                                    TCP/UDP ports
    flags=syn,ack                                               all listed TCP flags set
    proto=NAME_OR_NUMBER                                        any protocol word, or IP protocol 0-255
    and  or  not  ( )                                           combine; `and` binds tighter than `or`

Examples: `flags=syn and not flags=ack` (new connections), `src=10.0.0.0/8 and not arp`,
`(tcp or udp) and port=53`. Missing fields never match, but `not` inverts that, so
`not dport=443` also matches ARP. ARP packets use the sender IP as `src` and the target IP as `dst`.

## Supported protocols
| Layer | Protocols |
|---|---|
| Link | Ethernet II (EtherType; 802.3 length labelled), ARP (Ethernet/IPv4: requests, replies, probes, gratuitous) |
| Network | IPv4 (options, fragmentation flags, header checksum), IPv6 (fixed header) |
| Transport | TCP (flags, options on SYN, checksum), UDP (checksum) |
| Application (identified, not fully decoded) | ICMP, ICMPv6, HTTP/1.x, TLS (record layer), SSH (banner), FTP (control channel), DNS (first question), DHCP (message type) |

Identification order: IP protocol number, then payload signature, then port hint. A port alone never
gives a confirmed result.

## Architecture

    bytes ─► capture.py / pcap.py ─► CapturedPacket
                                        │
        ethernet ► arp | ipv4 | ipv6 ► tcp | udp ► protocols   (one parser per layer)
                                        │
             packetinfo.extract_info() ─┴─► filters.py  (structured fields, never raw bytes)
                                        │
                              records.build_record() ─► PacketRecord
                                        │              │
                              statistics.py        display.py (Rich; the only module importing it)

| Module | Role |
|---|---|
| `capture.py` | `AF_PACKET` socket, interface validation, packet generator, drop counter |
| `pcap.py` | Classic pcap reader/writer (both byte orders, micro/nanosecond) |
| `ethernet.py` `arp.py` `ipv4.py` `ipv6.py` `tcp.py` `udp.py` `transport.py` | Parsers; each validates lengths before using them and raises its own error type |
| `protocols.py` | Application protocol identification and safe string handling |
| `packetinfo.py` `filters.py` | Structured view of a frame; filter tokenizer, recursive-descent parser, predicates |
| `summary.py` `records.py` `statistics.py` `display.py` | Text summaries, flat records, bounded counters, Rich output |
| `signals.py` | SIGTERM handled like Ctrl+C |
| `__main__.py` | Command line, per-packet error guard, exit codes |

Design rules: every length or count from a packet is untrusted until checked against the bytes
actually present; every layer catches only its own error type, so a bad header never hides the
layers below it; malformed input produces a message, never a crash; network-derived text is
sanitized before printing and never interpreted as markup.

## Testing

    uv run pytest                                              # full suite (no root needed)
    sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider   # adds live tests

Tests use synthetic packets built by hand, mutation and fuzz tests with fixed seeds, exhaustive
truncation and byte-position sweeps, Scapy cross-checks, and live loopback traffic. See
`docs/verification.md` for comparison with Wireshark/tshark, and `docs/packet-basics.md` for the
protocol reference (header layouts, algorithms, per-phase limitations).

## Packet capture limitations
- Offloads (GRO/TSO) can deliver frames larger than the MTU; checksum offload makes outgoing and
  loopback packets look like `[bad ... checksum]`. These are reported, not hidden.
- Timestamps are taken in user space after `recvfrom`, not by the kernel or NIC.
- A slow reader loses packets; the kernel's drop counter is reported at the end. Display filtering
  runs in user space (no kernel BPF), so narrow filters and file output help only a little.
- Capturing on all interfaces can include non-Ethernet devices (tun/wg); a warning is printed for
  a named non-Ethernet interface, and pcap files always claim link type Ethernet.
- No reassembly of IP fragments or TCP streams, no connection tracking: only the packet that
  contains a signature is identified.
- Not supported: pcapng, link types other than Ethernet, VLAN unwrapping, IPv6 extension header
  walking, HTTP/2, QUIC/HTTP/3, DNS over HTTPS, snaplen-truncated packets (shown as malformed).
- Port-based hints and payload signatures can be faked. Identification is a heuristic for humans,
  not a security control.