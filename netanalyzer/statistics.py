"""Capture statistics with bounded memory."""

from collections import Counter

from netanalyzer.records import PacketRecord

# Sources are chosen by the sender. A scan with random addresses could create
# millions of distinct keys, so the address tables stop growing at this size.
MAX_TRACKED_ADDRESSES = 10_000


class Statistics:
    def __init__(self, max_tracked: int = MAX_TRACKED_ADDRESSES) -> None:
        self.max_tracked = max_tracked
        self.total_packets = 0
        self.total_bytes = 0
        self.by_protocol: Counter[str] = Counter()  # naturally bounded
        self.sources: Counter[str] = Counter()
        self.destinations: Counter[str] = Counter()
        self.untracked_addresses = 0  # new addresses skipped because a table was full

    def _count_address(self, table: Counter[str], address: str) -> None:
        if address in table or len(table) < self.max_tracked:
            table[address] += 1
        else:
            self.untracked_addresses += 1

    def add(self, record: PacketRecord) -> None:
        self.total_packets += 1
        self.total_bytes += record.length
        self.by_protocol[record.protocol] += 1
        self._count_address(self.sources, record.src)
        self._count_address(self.destinations, record.dst)

    def top_sources(self, n: int = 5) -> list[tuple[str, int]]:
        return self.sources.most_common(n)

    def top_destinations(self, n: int = 5) -> list[tuple[str, int]]:
        return self.destinations.most_common(n)