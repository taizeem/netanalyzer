import struct


def test_big_vs_little_endian() -> None:
    raw = b"\x08\x00"  # these are the bytes in an Ethernet frame's EtherType field
    (network_order,) = struct.unpack("!H", raw)  # '!' = network (big-endian), 'H' = unsigned 16-bit
    (little_endian,) = struct.unpack("<H", raw)
    assert network_order == 0x0800  # IPv4
    assert little_endian == 0x0008  # wrong interpretation


def test_unpack_an_ethernet_header_by_offsets() -> None:
    frame = (
        b"\xff\xff\xff\xff\xff\xff"  # bytes 0-5: destination MAC (broadcast)
        b"\x00\x11\x22\x33\x44\x55"  # bytes 6-11: source MAC
        b"\x08\x06"                  # bytes 12-13: EtherType (ARP)
    )
    dst, src, ethertype = struct.unpack("!6s6sH", frame[:14])
    assert struct.calcsize("!6s6sH") == 14
    assert dst == b"\xff" * 6
    assert src.hex(":") == "00:11:22:33:44:55"
    assert ethertype == 0x0806


def test_split_a_byte_into_nibbles() -> None:
    first_byte = 0x45  # first byte of an IPv4 header
    assert first_byte >> 4 == 4           # version
    assert first_byte & 0x0F == 5         # header length in 32-bit words (5 * 4 = 20 bytes)