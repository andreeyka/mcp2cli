"""Subprocess helper: hold an AuthStore lock until told to release.

argv: directory, server_url, ready_file, release_file, tokens_json_or_empty
"""

import sys
import time
from pathlib import Path

from mcp2cli.auth_store import AuthRecord, AuthStore


def main(argv: list[str]) -> int:
    directory, server_url, ready_file, release_file, tokens_json = argv
    store = AuthStore(server_url, directory=Path(directory))
    store.acquire(5)
    Path(ready_file).touch()
    deadline = time.monotonic() + 30
    while not Path(release_file).exists():
        if time.monotonic() > deadline:
            return 1
        time.sleep(0.02)
    if tokens_json:
        store.save(AuthRecord.model_validate_json(tokens_json))
    store.release()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
