import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest
from mcp.shared.auth import OAuthToken

from mcp2cli.auth_store import (
    AuthFailure,
    AuthRecord,
    AuthStore,
    LockBusy,
    TokenState,
    server_key_for,
)

URL = "https://as.example.com/mcp"
AC = "authorization_code"
HOLDER = Path(__file__).parent / "_auth_lock_holder.py"


def _record(**kw):
    base = dict(
        server_url=URL,
        client_id="cid",
        tokens=OAuthToken(access_token="AT", token_type="Bearer", refresh_token="RT"),
        expires_at=2000.0,
    )
    return AuthRecord(**{**base, **kw})


def test_roundtrip(tmp_path):
    store = AuthStore(URL, directory=tmp_path / "auth")
    assert store.load() is None
    store.save(_record())
    assert store.load() == _record()


def test_constructor_touches_no_disk(tmp_path):
    AuthStore(URL, directory=tmp_path / "auth")
    assert not (tmp_path / "auth").exists()


def test_default_directory_read_at_call_time(tmp_path):
    assert AuthStore(URL).directory == tmp_path / "auth"


def test_server_key_is_stable_and_distinct():
    assert server_key_for(URL) == server_key_for(URL)
    assert len(server_key_for(URL)) == 16
    assert server_key_for(URL) != server_key_for(URL + "/x")


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_modes(tmp_path):
    store = AuthStore(URL, directory=tmp_path / "auth")
    store.save(_record())
    assert stat.S_IMODE(store.directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(store.record_path.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    "content", ["", "{", "[]", '{"schema_version": 99, "server_url": "x"}']
)
def test_unusable_record_is_absent(tmp_path, content):
    store = AuthStore(URL, directory=tmp_path)
    store.record_path.write_text(content)
    assert store.load() is None


def test_delete(tmp_path):
    store = AuthStore(URL, directory=tmp_path)
    store.delete()
    store.save(_record())
    store.delete()
    assert store.load() is None


def test_token_state():
    assert _record().token_state("cid", now=2000.0, grant_type=AC) is TokenState.ABSENT
    r = _record(discovery={})
    assert r.token_state("cid", now=1999.0, grant_type=AC) is TokenState.VALID
    assert r.token_state("cid", now=2000.0, grant_type=AC) is TokenState.REFRESHABLE
    assert r.token_state("other", now=1999.0, grant_type=AC) is TokenState.ABSENT
    assert _record(expires_at=None).token_state("cid", now=9e9, grant_type=AC) is TokenState.VALID
    no_rt = _record(tokens=OAuthToken(access_token="AT", token_type="Bearer"))
    assert no_rt.token_state("cid", now=2000.0, grant_type=AC) is TokenState.ABSENT


def test_token_state_respects_the_grant():
    cc = _record(grant_type="client_credentials")
    assert cc.token_state("cid", now=1999.0, grant_type=AC) is TokenState.ABSENT
    assert (
        cc.token_state("cid", now=1999.0, grant_type="client_credentials")
        is TokenState.VALID
    )
    # Written before grant_type existed: either grant may use it.
    legacy = _record()
    for grant in (AC, "client_credentials"):
        assert legacy.token_state("cid", now=1999.0, grant_type=grant) is TokenState.VALID


def test_exit_codes():
    assert AuthFailure.LOGIN_REQUIRED.exit_code == 3
    assert AuthFailure.STORE_NOT_WRITABLE.exit_code == 4
    assert AuthFailure.REFRESH_UNAVAILABLE.exit_code == 5
    assert AuthFailure.LOGIN_NOT_COMPLETED.exit_code == 1
    assert AuthFailure.LOGIN_REQUIRED == "login_required"


def test_stale_lock_file_does_not_block(tmp_path):
    store = AuthStore(URL, directory=tmp_path)
    store.lock_path.write_text("")
    store.acquire(0.5)
    assert store.holds_lock
    store.acquire(0.5)  # re-entrant no-op
    store.release()
    assert not store.holds_lock
    store.release()



def test_lock_taken_in_a_worker_thread_is_released_by_another(tmp_path):
    """The async flow acquires in a worker thread and releases on the loop."""
    import threading

    store = AuthStore(URL, directory=tmp_path)
    worker = threading.Thread(target=store.acquire, args=(0.5,))
    worker.start()
    worker.join()
    assert store.holds_lock
    store.release()
    assert not store.holds_lock
    other = AuthStore(URL, directory=tmp_path)
    other.acquire(0.5)
    other.release()

def _wait_for(path: Path, timeout: float = 10) -> None:
    deadline = time.monotonic() + timeout
    while not path.exists():
        assert time.monotonic() < deadline, f"timed out waiting for {path}"
        time.sleep(0.02)


def test_lock_excludes_other_process(tmp_path):
    ready, release = tmp_path / "ready", tmp_path / "release"
    tokens = _record().model_dump_json()
    holder = subprocess.Popen(
        [sys.executable, str(HOLDER), str(tmp_path), URL, str(ready), str(release), tokens]
    )
    try:
        _wait_for(ready)
        store = AuthStore(URL, directory=tmp_path)
        with pytest.raises(LockBusy) as e:
            store.acquire(0.3)
        assert e.value.server_url == URL
        release.touch()
        assert holder.wait(timeout=10) == 0
    finally:
        if holder.poll() is None:
            holder.kill()
    store.acquire(5)
    store.release()
    assert store.load() == _record()


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="needs POSIX permissions"
)
def test_is_writable(tmp_path):
    d = tmp_path / "auth"
    d.mkdir()
    assert AuthStore(URL, directory=d).is_writable()
    d.chmod(0o500)
    try:
        assert not AuthStore(URL, directory=d).is_writable()
        assert AuthStore(URL, directory=d).load() is None
    finally:
        d.chmod(0o700)


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="needs POSIX permissions"
)
def test_acquire_on_read_only_directory_raises_os_error(tmp_path):
    """The store reports the OS failure; mapping it to an exit code is the CLI's job."""
    d = tmp_path / "auth"
    d.mkdir()
    d.chmod(0o500)
    try:
        with pytest.raises(PermissionError):
            AuthStore(URL, directory=d).acquire(0.3)
    finally:
        d.chmod(0o700)
