"""Cross-platform exclusive interprocess file locking (POSIX fcntl / Windows msvcrt)."""

from __future__ import annotations

import contextlib
import errno
import os
import time
from pathlib import Path
from typing import Iterator

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]
    import msvcrt

_RETRY_ERRNOS = frozenset({errno.EACCES, errno.EDEADLK, 13, 36})
_RETRY_WINERRORS = frozenset({33, 36})


@contextlib.contextmanager
def exclusive_file_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an exclusive interprocess lock on lock_path."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as lf:
        if fcntl is not None:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
        else:
            lf.seek(0, os.SEEK_END)
            if lf.tell() == 0:
                lf.write(b"\0")
                lf.flush()
            while True:
                lf.seek(0)
                try:
                    msvcrt.locking(lf.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError as exc:
                    winerr = getattr(exc, "winerror", None)
                    if exc.errno in _RETRY_ERRNOS or winerr in _RETRY_WINERRORS:
                        time.sleep(0.02)
                        continue
                    raise
            try:
                yield
            finally:
                lf.seek(0)
                try:
                    msvcrt.locking(lf.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
