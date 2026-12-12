import pytest

from netanalyzer.__main__ import main


def test_list_interfaces_prints_loopback(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--list-interfaces"]) == 0
    assert "lo" in capsys.readouterr().out.splitlines()


def test_invalid_interface_returns_error_code(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["-i", "nope0"]) == 1
    assert "nope0" in capsys.readouterr().err


def test_count_below_one_is_rejected() -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--count", "0"])
    assert exc_info.value.code == 2  # argparse's exit code for usage errors