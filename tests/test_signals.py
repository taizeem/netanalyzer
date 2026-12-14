import signal
import threading

import pytest

from netanalyzer.signals import sigterm_as_interrupt


def test_the_handler_is_installed_only_inside_the_block() -> None:
    before = signal.getsignal(signal.SIGTERM)
    with sigterm_as_interrupt():
        handler = signal.getsignal(signal.SIGTERM)
        assert handler != before and callable(handler)
        with pytest.raises(KeyboardInterrupt):
            handler(signal.SIGTERM, None)  # type: ignore[operator]
    assert signal.getsignal(signal.SIGTERM) == before


def test_the_handler_is_restored_even_when_the_block_raises() -> None:
    before = signal.getsignal(signal.SIGTERM)
    with pytest.raises(RuntimeError):
        with sigterm_as_interrupt():
            raise RuntimeError("boom")
    assert signal.getsignal(signal.SIGTERM) == before


def test_using_it_from_a_non_main_thread_is_harmless() -> None:
    outcome: list[str] = []

    def work() -> None:
        with sigterm_as_interrupt():  # signal.signal raises ValueError off the main thread
            outcome.append("ran")

    thread = threading.Thread(target=work)
    thread.start()
    thread.join()
    assert outcome == ["ran"]