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