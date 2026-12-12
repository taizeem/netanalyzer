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