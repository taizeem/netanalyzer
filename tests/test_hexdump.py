from netanalyzer.hexdump import hexdump


def test_empty_input_gives_empty_string() -> None:
    assert hexdump(b"") == ""


def test_short_line_is_padded_so_ascii_column_aligns() -> None:
    line = hexdump(b"AB")
    assert line.startswith("00000000  41 42")
    assert line.endswith("  AB")
    
    # The ASCII column must start at the same position as in a full 16-byte row.
    # Line length minus the ASCII text length = where the ASCII column begins.
    full_row = hexdump(bytes(16)).splitlines()[0]
    assert len(line) - len("AB") == len(full_row) - 16


def test_non_printable_bytes_become_dots() -> None:
    assert hexdump(b"\x00A\xff").endswith("  .A.")


def test_multiple_rows_have_increasing_offsets() -> None:
    lines = hexdump(bytes(range(20))).splitlines()
    assert len(lines) == 2
    assert lines[1].startswith("00000010  ")