# Verification against independent decoders

Our own tests share our understanding of the specs, so we also compare against decoders
written by other people.

## 1. Scapy (automatic, dev-only)
`uv run pytest tests/test_scapy_crosscheck.py` decodes the same bytes with Scapy and compares
every header field. Skipped if Scapy is not installed. Scapy is never used by the analyzer itself.

## 2. Live kernel traffic (root)
`sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider tests/test_live.py -v`
captures real TCP, UDP/ICMP and IPv6 traffic on loopback and checks the TCP sequence/acknowledgment
arithmetic and the ICMP port-unreachable reply.

## 3. Wireshark / tshark
Synthetic capture covering every supported protocol:

    PYTHONPATH=. uv run python scripts/make_sample_pcap.py sample.pcap
    uv run python -m netanalyzer -r sample.pcap -v
    wireshark sample.pcap

Automatic comparison of addresses and ports (needs `sudo apt install tshark`):

    PYTHONPATH=. uv run python scripts/compare_with_tshark.py sample.pcap
    PYTHONPATH=. uv run python scripts/compare_with_tshark.py your-own-capture.pcap

Open a real capture of your own traffic in both tools and compare the columns by eye.

## Differences that are not bugs
| Topic | Wireshark | netanalyzer |
|---|---|---|
| TCP sequence numbers | Relative to the ISN by default (Preferences > Protocols > TCP) | Raw on-wire values; untick "Relative sequence numbers" to compare |
| Checksums | Validation may be off by default (Preferences > Protocols) | Always verified and reported; loopback and outgoing packets often look bad because of checksum offload |
| Fragments, TCP streams | Reassembled | Never reassembled; fragments show no ports |
| IPv6 extension headers | Walked | Not walked, so the transport layer behind them is not decoded |
| Application protocols | Port-based and heuristic dissectors, many more protocols | Seven protocols, payload-verified; a port alone is only a `?` hint and is not counted in statistics |
| Synthetic samples | Flags the fake TLS/DNS content as malformed | Identifies by header structure only |
| Snaplen-truncated packets | Decoded as far as the bytes go | Shown as `[bad IPv4: packet truncated ...]` |

## Real mismatches to investigate
Different addresses, ports, flags, TTL, lengths or protocol numbers for the same packet.
Check first whether it is an offload artifact or one of the differences above, then check the
spec: either decoder can be wrong.