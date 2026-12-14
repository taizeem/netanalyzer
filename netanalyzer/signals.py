"""Signal handling for clean shutdown."""

import signal
from collections.abc import Iterator
from contextlib import contextmanager
from types import FrameType


def _raise_keyboard_interrupt(signum: int, frame: FrameType | None) -> None:
    raise KeyboardInterrupt


@contextmanager
def sigterm_as_interrupt() -> Iterator[None]:
    """Treat SIGTERM like Ctrl+C inside the block, then restore the old handler.

    Without this, `kill` ends the process at once: no cleanup, no summary.
    """
    installed = False
    previous = None
    try:
        previous = signal.signal(signal.SIGTERM, _raise_keyboard_interrupt)
        installed = True
    except ValueError:  # handlers can only be installed from the main thread
        pass
    try:
        yield
    finally:
        if installed:
            signal.signal(signal.SIGTERM, previous if previous is not None else signal.SIG_DFL)