# Packet basics cheat sheet

## Layers
Link (Ethernet) -> Internet (IP) -> Transport (TCP/UDP) -> Application

## Ethernet header (14 bytes)
| Offset | Size | Field |
|---|---|---|
| 0 | 6 | Destination MAC |
| 6 | 6 | Source MAC |
| 12 | 2 | EtherType |

## EtherType values
0x0800 IPv4, 0x86DD IPv6, 0x0806 ARP

## IPv4 protocol numbers
1 ICMP, 6 TCP, 17 UDP

## Byte order
Network byte order is big-endian. In Python's struct, use "!".

## EtherType vs 802.3 length
Type field >= 0x0600 is an EtherType; <= 1500 is an IEEE 802.3 length.

## MAC address bits (first byte)
0x01 = group (multicast/broadcast), 0x02 = locally administered.

## Padding
Frames under 60 bytes (no FCS) are zero-padded. The Ethernet payload can
contain trailing padding; use the inner protocol's length field.

## Limitations
802.1Q VLAN tags are labelled but not unwrapped. FCS is not visible.


## ARP (Ethernet/IPv4, 28 bytes)
| Offset | Size | Field |
|---|---|---|
| 0 | 2 | Hardware type (1 = Ethernet) |
| 2 | 2 | Protocol type (0x0800 = IPv4) |
| 4 | 1 | Hardware address length (6) |
| 5 | 1 | Protocol address length (4) |
| 6 | 2 | Opcode (1 = request, 2 = reply) |
| 8 | 6 | Sender MAC |
| 14 | 4 | Sender IP |
| 18 | 6 | Target MAC |
| 24 | 4 | Target IP |

Probe: sender IP 0.0.0.0. Gratuitous: sender IP == target IP.
Only Ethernet/IPv4 ARP is decoded; other combinations are reported as unsupported.
ARP is unauthenticated, so spoofing is possible.

## IPv4 header (20-60 bytes)
| Offset | Size | Field |
|---|---|---|
| 0 | 4 bits | Version (4) |
| 0 | 4 bits | IHL (32-bit words; header = IHL * 4 bytes) |
| 1 | 6+2 bits | DSCP, ECN |
| 2 | 2 | Total length (bytes, header included) |
| 4 | 2 | Identification |
| 6 | 3+13 bits | Flags (reserved, DF, MF), fragment offset (8-byte units) |
| 8 | 1 | TTL |
| 9 | 1 | Protocol (1 ICMP, 6 TCP, 17 UDP) |
| 10 | 2 | Header checksum |
| 12 | 4 | Source address |
| 16 | 4 | Destination address |
| 20 | 0-40 | Options |

Validation order: length >= 20, version, IHL >= 5, length >= IHL*4,
total_length >= header length, total_length <= bytes available.
Payload = data[header_len:total_length] (this removes Ethernet padding).

## IPv4 checksum
Ones' complement sum of 16-bit words, carries folded, then inverted.
A valid header sums (with its checksum) to 0xFFFF, so the check yields 0.
Reported but not enforced: offloads can produce captures with odd checksums.

## Fragmentation
Fragments share an identification. Only the offset-0 fragment holds the
TCP/UDP/ICMP header. is_fragment = MF set or offset > 0.

## IPv6 header (40 bytes, fixed)
| Offset | Size | Field |
|---|---|---|
| 0 | 4 bits | Version (6) |
| 0 | 8 bits | Traffic class |
| 1 | 20 bits | Flow label |
| 4 | 2 | Payload length (excludes the 40-byte header) |
| 6 | 1 | Next header (6 TCP, 17 UDP, 58 ICMPv6) |
| 7 | 1 | Hop limit |
| 8 | 16 | Source address |
| 24 | 16 | Destination address |

## Limitations 
- IPv6 extension headers are not walked: Next Header 0/43/44/60 is shown by name,
  and the transport header behind them is not reached yet.
- IPv6 jumbograms are not supported.
- IPv4 packets with total_length 0 (seen with some offload setups) are reported malformed.
- No fragment reassembly.



## TCP header (20-60 bytes)
| Offset | Size | Field |
|---|---|---|
| 0 | 2 | Source port |
| 2 | 2 | Destination port |
| 4 | 4 | Sequence number |
| 8 | 4 | Acknowledgment number |
| 12 | 4 bits | Data offset (32-bit words; header = offset * 4) |
| 12-13 | 9 bits | Flags: NS (low bit of byte 12), CWR ECE URG ACK PSH RST SYN FIN (byte 13) |
| 14 | 2 | Window |
| 16 | 2 | Checksum |
| 18 | 2 | Urgent pointer |
| 20 | 0-40 | Options |

TCP has no length field: payload length = IP payload length - header length.
Validation order: length >= 20, data offset >= 5, offset*4 <= bytes available.

Flag masks: FIN 0x01, SYN 0x02, RST 0x04, PSH 0x08, ACK 0x10, URG 0x20, ECE 0x40, CWR 0x80, NS 0x100.

Sequence numbers count bytes. SYN and FIN each consume one number.
ack = next byte expected. Handshake: SYN(seq=x) -> SYN,ACK(seq=y, ack=x+1) -> ACK(seq=x+1, ack=y+1).

## TCP options
Kind 0 = end of list, kind 1 = NOP (both single bytes). Every other option is
kind, length, data, where length counts all three. Length < 2 or a length that
runs past the options area is malformed.
Common kinds: 2 MSS, 3 window scale, 4 SACK permitted, 5 SACK, 8 timestamps.

## UDP header (8 bytes)
| Offset | Size | Field |
|---|---|---|
| 0 | 2 | Source port |
| 2 | 2 | Destination port |
| 4 | 2 | Length (header + data, >= 8) |
| 6 | 2 | Checksum (0 = none over IPv4; mandatory over IPv6) |

## TCP/UDP checksum
Ones' complement checksum over a pseudo-header + segment.
IPv4 pseudo-header: src(4) dst(4) zero(1) protocol(1) length(2).
IPv6 pseudo-header: src(16) dst(16) length(4) zeros(3) next header(1).
Checksum offload makes locally generated and loopback traffic look "bad".

## Limitations
- IP fragments are not decoded; there is no fragment or TCP stream reassembly.
- Sequence numbers are raw (not relative to the ISN); there is no connection tracking.
- The window is shown unscaled.
- IPv6 extension headers are not walked, so TCP/UDP behind them is not reached.
- Checksum failures are reported, not enforced, because of offload.


## Protocol identification
Evidence, strongest first: IP protocol number (ICMP), payload signature, port hint.
A port alone never gives a confirmed result; it is shown as `NAME?`.
Payload beats port. Weak signatures (FTP text replies look like SMTP's) also need the port.

| Protocol | How it is recognized |
|---|---|
| ICMP / ICMPv6 | IP protocol 1 / 58; type and code named from the first two bytes |
| TLS | 5-byte record header: type 20-23, version 0x0300-0x0304, length 1..18432 |
| SSH | Banner line `SSH-<ver>-<software>[ comments]\r\n` (first packet only) |
| HTTP/1.x | Full request line (`METHOD target HTTP/1.x`) or status line |
| FTP | Port 21 plus command or reply text; arguments never displayed |
| DNS | Port 53; header sanity, counts must fit the packet, first question parses |
| DHCP | Ports 67/68; BOOTP header, magic cookie 63 82 53 63 at offset 236, option 53 |

## DNS header and names
12 bytes: ID, flags (QR, opcode, AA, TC, RD, RA, Z, AD, CD, RCODE), then four counts.
Names are length-prefixed labels ending in a zero byte. Length bytes with the top
two bits set are compression pointers; we reject them instead of following them.

## Safe display
Everything from the network is sanitized (printable ASCII only, truncated)
before printing, so crafted packets cannot inject terminal escape sequences.
Credentials (FTP PASS) are never shown.

## Limitations 
- No connection tracking or stream reassembly: only the packet that contains a
  signature is identified; later encrypted packets show a port hint at most.
- Signatures split across TCP segments are missed.
- Not detected: HTTP/2, HTTP/3/QUIC, DNS over HTTPS (looks like TLS), mDNS, LLMNR,
  DHCPv6, FTP data connections, DNS on non-standard ports.
- A fake banner or header defeats identification; this is a heuristic, not a security control.
- ICMP checksums are not verified.

## Packet filters 
Filters are display filters: every packet is received and parsed, then tested.
(tcpdump instead compiles a BPF program that runs in the kernel.)

Grammar, loosest to tightest:
    or_expr  := and_expr { "or" and_expr }
    and_expr := not_expr { "and" not_expr }
    not_expr := "not" not_expr | "(" or_expr ")" | term
Keywords and values are case-insensitive. Adjacent terms need an explicit and/or.

| Term | Meaning |
|---|---|
| `ip`, `ip4`/`ipv4`, `ip6`/`ipv6`, `arp` | EtherType of the frame |
| `tcp`, `udp` | IP protocol / next header is 6 / 17 |
| `icmp`, `icmp6`/`icmpv6` | IPv4 protocol 1 / IPv6 next header 58 |
| `http`, `tls`, `ssh`, `ftp`, `dns`, `dhcp` | Identified by payload signature (a port hint does not count) |
| `src=`, `dst=`, `host=` | Address or CIDR network (IPv4 or IPv6); `host` matches either side |
| `sport=`, `dport=`, `port=` | TCP/UDP port 0-65535; `port` matches either side |
| `flags=syn,ack` | All listed TCP flags set (fin syn rst psh ack urg ece cwr ns) |
| `proto=` | Any protocol word above, or an IP protocol number 0-255 |

ARP packets use the sender IP as `src` and the target IP as `dst`.
Missing fields never match, but `not` inverts that: `not dport=443` also matches ARP.
`!=`, `&&` and `||` are not supported; use `not`, `and`, `or`.
Examples: `flags=syn and not flags=ack` (new connections), `udp or tcp and dport=443`
(precedence: and binds tighter than or), `src=10.0.0.0/8 and not arp`.

## Limitations 
- Display filtering only: unmatched packets still cost a kernel-to-user copy, so a very busy
  link can drop packets (no BPF attachment).
- Fragments have no ports or flags, so port and flag filters never match them.
- IPv6 extension headers hide the transport header, so `tcp`/`udp` miss those packets.
- No MAC-address or length filters, no port ranges, no connection-level filters.
- Filtering parses each packet separately from the display code 

## Display and statistics 
Pipeline: bytes -> extract_info() (shared by filter and record) -> PacketRecord ->
Statistics / PacketPrinter. Rich is imported only in display.py.

Protocol column = highest layer proven by the bytes: verified application protocol,
then IP protocol, then ARP/IPv4/IPv6, then a hex EtherType, then Malformed.
A port guess ("TLS?") never appears there or in the statistics.

Statistics: total packets, total bytes (frame sizes as delivered to the socket),
packets per protocol, top source/destination addresses. Address tables are capped at
10,000 distinct addresses so a scan with random sources cannot exhaust memory;
skipped entries are reported.

Terminal safety: network-derived text is rendered with rich.text.Text (never as
markup) and non-printable characters are replaced with '.'.

## Limitations 
- Displayed packets are parsed twice (structure for filtering, text for the Info column).
- Top talkers are only as trustworthy as the source field (spoofing, NAT).
- Offloads can make frame lengths exceed the MTU, which inflates byte totals.
- No live-updating table; rows stream and statistics print at the end.
- Timestamps are taken in user space after recvfrom

## PCAP file format
Global header (24 bytes), then records of: 16-byte record header + packet bytes.

| Global header offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic: 0xA1B2C3D4 (microseconds) or 0xA1B23C4D (nanoseconds) |
| 4 | 2 | Version major (2) |
| 6 | 2 | Version minor (4) |
| 8 | 4 | Time zone offset (signed, always 0) |
| 12 | 4 | Timestamp accuracy (always 0) |
| 16 | 4 | Snaplen |
| 20 | 4 | Link type (1 = Ethernet) |

| Record header offset | Size | Field |
|---|---|---|
| 0 | 4 | Timestamp seconds (since 1970, unsigned) |
| 4 | 4 | Timestamp microseconds (or nanoseconds) |
| 8 | 4 | Captured length (bytes stored in the file) |
| 12 | 4 | Original length (bytes on the wire; larger than captured if snaplen cut it) |

Byte order is the writer's native order, not network order. The magic number reveals
it: `d4 c3 b2 a1` on disk is little-endian, `a1 b2 c3 d4` is big-endian. Readers try both.
We write little-endian, microsecond files; we read both orders and both resolutions.

Reading untrusted files: the captured length is attacker-controlled. We cap it
(262,144 bytes) and compare it to the original length before reading, read one
record at a time, and treat a short read as truncation. A truncated file is normal
(interrupted capture): packets before the cut are kept and a warning is printed.

Not supported: pcapng, link types other than Ethernet (for example 113, Linux cooked,
from `tcpdump -i any`), compressed files.

## Limitations
- The Len column shows the captured length; the original length of snaplen-truncated
  packets is not displayed.
- Timestamps come from user space at capture time (after recvfrom), not from the kernel
  or NIC, so they are slightly late and can jitter under load.
- Saving from all interfaces can include non-Ethernet devices (VPN/tunnel) mislabelled as Ethernet.
- The time zone field is ignored (it is 0 in practice). A fraction field out of range is accepted.
- Output files are flushed per packet (safe on Ctrl+C, but slower than buffered writes).

## Failure handling 
| Kind | Example | Response |
|---|---|---|
| Environment | no CAP_NET_RAW, unknown interface, interface down, disk full | stderr message, exit 1 |
| Bad input | truncated frame, lying length, corrupt pcap | per-layer exception, partial decode shown |
| Our bug | unexpected exception while analyzing a packet | contained per packet, counted, reported with bytes |
| Interruption | Ctrl+C, SIGTERM, `| head` | clean stop, summary, valid output files |

The per-packet guard catches `Exception` only (never BaseException) and wraps parsing and row
rendering, not printing: an OSError while printing must reach the broken-pipe handler.

Signals: SIGINT -> KeyboardInterrupt. SIGTERM is converted to the same path (default action
would terminate without cleanup). SIGPIPE is ignored by Python, so a closed pipe raises
BrokenPipeError, which ends the run quietly.

Packet drops: getsockopt(SOL_PACKET=263, PACKET_STATISTICS=6) returns struct tpacket_stats
{u32 tp_packets, u32 tp_drops} in native byte order; reading it resets the counters.
Interface type: /sys/class/net/<name>/type (ARPHRD: 1 Ethernet, 772 loopback; others such as
65534 for tun/wg carry no Ethernet header).

## Limitations 
- Packets cut by a snaplen (e.g. `tcpdump -s 96`) decode as "[bad IPv4: packet truncated]";
  an "allow truncation" mode is not implemented.
- A packet whose analysis hits an internal error is neither displayed nor saved.
- An interface that is up but idle is indistinguishable from a broken capture.
- Drop counts are per socket; drops by the NIC or driver are not visible here (see `ip -s link`).
- No receive-buffer tuning (SO_RCVBUF) and no kernel-side BPF filtering.