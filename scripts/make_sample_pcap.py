"""Write the sample frames to a pcap, to open in Wireshark.

Run from the project root:
    PYTHONPATH=. uv run python scripts/make_sample_pcap.py [output.pcap]
"""

import sys

from netanalyzer.pcap import PcapError, create_pcap
from tests.frames import sample_frames


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else "sample.pcap"
    try:
        with create_pcap(path) as writer:  # refuses to overwrite an existing file
            for index, (_name, frame) in enumerate(sample_frames()):
                writer.write(1_700_000_000.0 + index * 0.001, frame)
    except (PcapError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"wrote {len(sample_frames())} frames to {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())