"""Filesystem helpers shared by the cache, usage and credential stores."""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path


def atomic_write_text(path: Path, payload: str) -> None:
    """Write ``payload`` to ``path`` atomically with private (0600) permissions.

    A plain write_text() is not atomic: an interrupt, a full disk or two
    concurrent mcp2cli runs can leave a half-written file behind, which is
    how a cache entry becomes corrupt in the first place. Write to a freshly
    created private temp file in the same directory, then os.replace() it
    into place -- readers only ever observe the old file or the new one.

    The temp file comes from tempfile.mkstemp(), so every writer gets storage
    of its own. A pid-derived name does not: two threads of one process share
    it, and each open() truncates whatever the other has written so far, so
    the file that gets replaced into place is a splice of both payloads.

    Any failure -- including Ctrl-C -- removes the temp file, leaves the file
    already on disk untouched and raises OSError. The parent directory must
    already exist.
    """
    fd, tmp = tempfile.mkstemp(
        dir=str(path.parent), prefix=f"{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        # Windows refuses to replace a file that another process holds open for
        # reading, so a concurrent reader turns the swap into PermissionError.
        # Readers only hold the file for one read, so retry briefly.
        for attempt in range(6):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if attempt == 5:
                    raise
                time.sleep(0.01)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
