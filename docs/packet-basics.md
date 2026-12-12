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