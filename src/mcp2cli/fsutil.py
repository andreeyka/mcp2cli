"""Filesystem helpers shared by the cache, usage and credential stores."""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path


def make_private_dir(path: Path) -> None:
    """Create a private directory, including when the umask removes owner bits."""
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        path.chmod(0o700)


def atomic_write_text(path: Path, text: str) -> None:
    """Atomically replace ``path`` with ``text``, readable by the owner only.

    A plain write_text() is not atomic: an interrupt, a full disk or two
    concurrent mcp2cli runs can leave a half-written file behind. Write to a
    freshly created temp file in the same directory, then os.replace() it
    into place -- readers only ever observe the old file or the new one.

    The temp file comes from tempfile.mkstemp(), so every writer gets storage
    of its own. A pid-derived name does not: two threads of one process share
    it, and each open() truncates whatever the other has written so far, so
    the file that gets replaced into place is a splice of both payloads.
    mkstemp() also creates the file 0600 whatever the umask, so secrets
    (OAuth tokens, client secrets, session tokens) are never readable by
    other accounts, not even briefly. Windows ignores the mode.

    Windows refuses to replace a file that another process holds open for
    reading, so a concurrent reader turns the swap into PermissionError.
    Readers only hold the file for one read, so the swap is retried briefly
    before PermissionError is raised.

    Any failure -- including Ctrl-C -- removes the temp file and leaves the
    file already on disk untouched.
    """
    fd, tmp = tempfile.mkstemp(
        dir=str(path.parent), prefix=f"{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        for attempt in range(6):
            try:
                os.replace(tmp, path)
                return
            except PermissionError as exc:
                if attempt == 5:
                    raise PermissionError(
                        exc.errno, exc.strerror, str(path)
                    ) from exc
                time.sleep(0.01)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
