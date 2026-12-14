"""Compare netanalyzer's decoding of a pcap with tshark's (Wireshark's command-line tool).

Checks source/destination addresses for every IP packet, and ports where we decoded them.
Run from the project root:
    PYTHONPATH=. uv run python scripts/compare_with_tshark.py capture.pcap
Exit code 0 = no mismatches, 1 = mismatches or a tool error.
"""

import shutil
import subprocess
import sys

from netanalyzer.pcap import PcapError, open_pcap
from netanalyzer.records import build_record

FIELDS = [
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
]


def tshark_rows(path: str) -> list[dict[str, str]]:
    command = ["tshark", "-r", path, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"]
    for field in FIELDS:
        command += ["-e", field]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise SystemExit(f"tshark failed: {result.stderr.strip()}")
    rows = []
    for line in result.stdout.splitlines():
        cells = line.split("\t")
        cells += [""] * (len(FIELDS) - len(cells))
        rows.append(dict(zip(FIELDS, cells)))
    return rows


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 1
    if shutil.which("tshark") is None:
        print("error: tshark is not installed (sudo apt install tshark)", file=sys.stderr)
        return 1
    path = sys.argv[1]
    rows = tshark_rows(path)
    try:
        with open_pcap(path) as reader:
            packets = list(reader)
    except PcapError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if len(packets) != len(rows):
        print(f"MISMATCH: we read {len(packets)} packets, tshark read {len(rows)}")
    mismatches = checked = notes = 0
    for number, (packet, row) in enumerate(zip(packets, rows), start=1):
        theirs_src = row["ip.src"] or row["ipv6.src"]
        theirs_dst = row["ip.dst"] or row["ipv6.dst"]
        if not theirs_src:
            continue  # not IP as far as tshark is concerned (ARP, LLDP...)
        checked += 1
        ours = build_record(number, packet.timestamp, packet.data)
        if (ours.src, ours.dst) != (theirs_src, theirs_dst):
            mismatches += 1
            print(f"MISMATCH packet {number}: ours {ours.src} -> {ours.dst}, "
                  f"tshark {theirs_src} -> {theirs_dst}")
        theirs_ports = (row["tcp.srcport"] or row["udp.srcport"],
                        row["tcp.dstport"] or row["udp.dstport"])
        if ours.src_port is None:
            if theirs_ports[0]:
                notes += 1  # e.g. a fragment or IPv6 extension header: we decode less
                print(f"note packet {number}: tshark found ports {theirs_ports}, we did not")
        elif (str(ours.src_port), str(ours.dst_port)) != theirs_ports:
            mismatches += 1
            print(f"MISMATCH packet {number}: ours ports {ours.src_port} -> {ours.dst_port}, "
                  f"tshark {theirs_ports[0]} -> {theirs_ports[1]}")
    print(f"checked {checked} IP packets: {mismatches} mismatches, {notes} notes")
    return 1 if mismatches or len(packets) != len(rows) else 0


if __name__ == "__main__":
    sys.exit(main())