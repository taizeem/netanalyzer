from netanalyzer.records import PacketRecord
from netanalyzer.statistics import Statistics


def make_record(
    src: str = "10.0.0.1", dst: str = "10.0.0.2", protocol: str = "TCP",
    length: int = 100, number: int = 1, summary: str = "",
) -> PacketRecord:
    return PacketRecord(
        number=number, timestamp=0.0, length=length, src=src, dst=dst,
        protocol=protocol, src_port=None, dst_port=None, summary=summary,
    )


def test_totals_and_protocol_counts() -> None:
    stats = Statistics()
    for protocol, length in [("TCP", 100), ("TCP", 60), ("UDP", 40)]:
        stats.add(make_record(protocol=protocol, length=length))
    assert stats.total_packets == 3
    assert stats.total_bytes == 200
    assert dict(stats.by_protocol) == {"TCP": 2, "UDP": 1}


def test_top_talkers_are_sorted_by_count() -> None:
    stats = Statistics()
    for src, dst in [("a", "x"), ("b", "x"), ("b", "y"), ("b", "x"), ("c", "x")]:
        stats.add(make_record(src=src, dst=dst))
    assert stats.top_sources(2) == [("b", 3), ("a", 1)]  # ties keep first-seen order
    assert stats.top_destinations(1) == [("x", 4)]
    assert len(stats.top_sources(10)) == 3  # asking for more than exist is fine


def test_empty_statistics() -> None:
    stats = Statistics()
    assert stats.total_packets == 0 and stats.total_bytes == 0
    assert stats.top_sources() == [] and stats.by_protocol.most_common() == []


def test_address_tables_stop_growing_but_keep_counting_known_addresses() -> None:
    stats = Statistics(max_tracked=2)
    for src in ["a", "b", "c", "a", "d"]:
        stats.add(make_record(src=src, dst="z"))
    assert dict(stats.sources) == {"a": 2, "b": 1}  # c and d did not fit
    assert stats.untracked_addresses == 2
    assert stats.total_packets == 5  # totals still include every packet


def test_a_flood_of_distinct_sources_cannot_exhaust_memory() -> None:
    stats = Statistics(max_tracked=100)
    for i in range(5000):
        stats.add(make_record(src=f"10.{i // 256}.{i % 256}.1"))
    assert len(stats.sources) == 100
    assert stats.total_packets == 5000
    assert stats.untracked_addresses == 4900