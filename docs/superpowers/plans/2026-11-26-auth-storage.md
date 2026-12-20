# OAuth Credential Storage Implementation Plan

> **Status:** done. All tasks are implemented on the fork's `main`; see the spec's status line.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One interactive login per server survives concurrent and sandboxed mcp2cli invocations: no lost registrations, no burned refresh tokens, no hangs, no writes or sockets when the token is valid.

**Architecture:** Credentials move out of the cache into a dedicated directory as one atomic pydantic record per server, guarded by a cross-process file lock. The SDK OAuth provider is still subclassed; a wrapper around its auth flow takes the lock before anything that changes the record, re-reads the record under the lock, and turns "the user must act" into a typed error with its own exit code. Three `--auth-*` flags drive login, status and logout through a probe request.

**Tech Stack:** Python >= 3.10, `mcp` SDK 1.26 to 2.x, `httpx`, `pydantic`, `filelock` (new), `anyio`, pytest.

**Spec:** `docs/superpowers/specs/2026-11-26-auth-storage-design.md`

## Global Constraints

- `requires-python = ">=3.10"`: `enum.StrEnum` does not exist. Fixed value sets are `class X(str, Enum)`, with extra attributes carried by the member through `__new__`.
- Works on `mcp==1.26.0`, `mcp<2` and `mcp>=2,<3`. SDK 2.x speaks `httpx2`; tests get the right module through the existing `_sdk_httpx()` helper in `tests/test_oauth.py`. Any SDK attribute used here must exist on all three; check before relying on one.
- Windows stays supported. No `fcntl`; locking is `filelock` only.
- Records are pydantic models, identifiers are `NewType`, no `# type: ignore`, no compatibility shims. Deleted code is deleted, not wrapped or re-exported.
- No code reads, migrates or deletes `~/.cache/mcp2cli/oauth/`.
- Session daemons (`--session-*`) are not touched.
- OAuth on the synchronous OpenAPI/GraphQL request path stays as it is (broken today, see the spec's non-goals). Do not fix it here and do not make it worse.
- Tests must never touch the real auth directory. Run tests with `uv run --system-certs --extra test pytest ...` (the corporate proxy needs `--system-certs`).
- Commits carry no AI attribution of any kind.
- Never run mcp2cli against real servers from tests or while verifying; the user's live tokens are in play.

## Review Focus

Conditions the spec implies but does not list as required coverage; each has a test in the task named.

1. The record file is empty, truncated, not JSON, or has an unknown `schema_version`: treated as no record, never a traceback (Task 2).
2. A lock file left behind by a killed process: does not block the next invocation (Task 2).
3. The server sends no `expires_in`: the token is used as valid, and a later 401 still reaches the refresh attempt (Task 4).
4. The same server URL is used with a different `--oauth-client-id` than the one the stored tokens were issued to: the stored tokens are not sent (Task 3).
5. Ctrl-C or any exception during an interactive login: the lock is released and the record is unchanged (Task 4).

## File Structure

- Create `src/mcp2cli/fsutil.py`: the one atomic file writer.
- Create `src/mcp2cli/auth_store.py`: record model, identifiers, failure codes, the store (load, save, delete, lock). Knows nothing about the SDK provider or the CLI.
- Modify `src/mcp2cli/__init__.py`: cache writes become best-effort; the OAuth block (`FileTokenStorage` through `build_oauth_provider`, about `:1012-1621`) is rewritten against the store; `--auth-*` flags and error mapping.
- Create `tests/test_auth_store.py`, `tests/_auth_lock_holder.py` (helper script for cross-process lock tests).
- Modify `tests/test_oauth.py`, `tests/test_cache.py`, `tests/test_usage.py`, `tests/conftest.py`.
- Modify `pyproject.toml`, `uv.lock`, `.github/workflows/*.yml`, `README.md`.

---

### Task 1: Atomic writer and best-effort cache

**Files:**
- Create: `src/mcp2cli/fsutil.py`
- Modify: `src/mcp2cli/__init__.py` (`save_cache` `:869-917`, `_save_usage` `:935-938`, `record_usage` `:941-948`)
- Test: `tests/test_cache.py`, `tests/test_usage.py`

**Interfaces:**
- Produces: `fsutil.atomic_write_text(path: Path, payload: str) -> None`. Temp file from `tempfile.mkstemp` in `path.parent` (so mode `0600`), write, flush, fsync, `os.replace`; on `PermissionError` from `os.replace` retry 6 times 10 ms apart (Windows readers); any failure removes the temp file and raises `OSError`. Does not create `path.parent`.

- [x] **Step 1: Write the failing tests**

```python
# tests/test_cache.py
def test_atomic_write_text_replaces_and_is_private(tmp_path):
    from mcp2cli.fsutil import atomic_write_text
    target = tmp_path / "x.json"
    target.write_text("old")
    atomic_write_text(target, "new")
    assert target.read_text() == "new"
    assert [p.name for p in tmp_path.iterdir()] == ["x.json"]
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600

def test_atomic_write_text_failure_keeps_old_file(tmp_path, monkeypatch):
    from mcp2cli import fsutil
    target = tmp_path / "x.json"
    target.write_text("old")
    monkeypatch.setattr(fsutil.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("boom")))
    with pytest.raises(OSError):
        fsutil.atomic_write_text(target, "new")
    assert target.read_text() == "old"
    assert [p.name for p in tmp_path.iterdir()] == ["x.json"]

@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs POSIX permissions")
def test_save_cache_on_readonly_dir_does_not_raise(tmp_path, monkeypatch):
    cache = tmp_path / "cache"; cache.mkdir(); cache.chmod(0o500)
    monkeypatch.setattr(mcp2cli, "CACHE_DIR", cache)
    mcp2cli.save_cache("k", {"a": 1})          # no exception
    assert mcp2cli.load_cached("k", 3600) is None

# tests/test_usage.py
@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs POSIX permissions")
def test_record_usage_on_readonly_dir_does_not_raise(tmp_path, monkeypatch):
    cache = tmp_path / "cache"; cache.mkdir(); cache.chmod(0o500)
    monkeypatch.setattr(mcp2cli, "CACHE_DIR", cache)
    monkeypatch.setattr(mcp2cli, "USAGE_FILE", cache / "usage.json")
    mcp2cli.record_usage("src", "tool")        # no exception
```

- [x] **Step 2: Run them, expect failure**

Run: `uv run --system-certs --extra test pytest tests/test_cache.py tests/test_usage.py -q`
Expected: the four new tests fail (`No module named 'mcp2cli.fsutil'`, `PermissionError`).

- [x] **Step 3: Implement**

Create `fsutil.atomic_write_text` by moving the body of `save_cache` into it. `save_cache` becomes: `CACHE_DIR.mkdir(parents=True, exist_ok=True)` then `atomic_write_text(...)`, the whole thing in `try/except OSError: return`. `_save_usage` does the same with `json.dumps(data, indent=2)`. Keep the existing docstring reasoning about atomicity on `atomic_write_text`.

- [x] **Step 4: Run the two files, expect all pass**

Run: `uv run --system-certs --extra test pytest tests/test_cache.py tests/test_usage.py -q`

- [x] **Step 5: Commit**

```bash
git add src/mcp2cli/fsutil.py src/mcp2cli/__init__.py tests/test_cache.py tests/test_usage.py
git commit -m "fix(cache): one atomic writer; cache and usage writes never fail a call"
```

---

### Task 2: The credential store

**Files:**
- Create: `src/mcp2cli/auth_store.py`, `tests/test_auth_store.py`, `tests/_auth_lock_holder.py`
- Modify: `pyproject.toml` (add `filelock` and `pydantic` to `dependencies`), `uv.lock` (`uv lock --system-certs`), `.github/workflows/*.yml` (add `filelock pydantic` to both `uv pip install "${{ matrix.mcp }}" ...` lines), `tests/conftest.py`

**Interfaces:**
- Consumes: `fsutil.atomic_write_text`.
- Produces, all in `mcp2cli.auth_store`:

```python
AUTH_DIR: Path  # os.environ["MCP2CLI_AUTH_DIR"] or Path.home()/".local"/"state"/"mcp2cli"/"auth", read at import
ServerKey = NewType("ServerKey", str)
def server_key_for(server_url: str) -> ServerKey      # sha256(server_url)[:16]

class AuthFailure(str, Enum):                          # members carry exit_code via __new__
    LOGIN_REQUIRED = ("login_required", 3)
    STORE_NOT_WRITABLE = ("store_not_writable", 4)
    REFRESH_UNAVAILABLE = ("refresh_unavailable", 5)   # transient token-endpoint failure
    exit_code: int

class AuthError(Exception):
    def __init__(self, failure: AuthFailure, message: str) -> None
    failure: AuthFailure
    message: str                                        # complete user-facing line, no "Error: " prefix

class TokenState(str, Enum): VALID = "valid"; REFRESHABLE = "refreshable"; ABSENT = "absent"

class AuthRecord(BaseModel):
    schema_version: Literal[1] = 1
    server_url: str
    client_id: str | None = None                        # client the tokens were issued to
    client: OAuthClientInformationFull | None = None    # only a dynamically registered client
    tokens: OAuthToken | None = None
    expires_at: float | None = None
    def tokens_for(self, client_id: str | None) -> OAuthToken | None   # None unless client_id == self.client_id
    def token_state(self, client_id: str | None, now: float) -> TokenState

class AuthStore:
    def __init__(self, server_url: str, *, directory: Path | None = None) -> None  # directory defaults to module AUTH_DIR read at call time; constructor touches no disk
    server_url: str; key: ServerKey; directory: Path; record_path: Path; lock_path: Path
    def load(self) -> AuthRecord | None        # missing, unreadable or invalid file -> None
    def save(self, record: AuthRecord) -> None # mkdir 0700 parents, atomic_write_text; raises OSError
    def delete(self) -> None                   # missing file is fine
    def is_writable(self) -> bool              # can create directory and open lock_path for append; never raises
    def acquire(self, timeout: float) -> None  # filelock.FileLock(lock_path); no-op if already held; on filelock.Timeout raises AuthError(LOGIN_REQUIRED, ...)
    def release(self) -> None                  # no-op if not held
    holds_lock: bool
```

`token_state`: `ABSENT` when `tokens_for(client_id)` is `None`; `VALID` when `expires_at is None or now < expires_at`; otherwise `REFRESHABLE` if the token has a `refresh_token`, else `ABSENT`.

`acquire` timeout message (exact): `another mcp2cli process is holding the login for {server_url}`.

- [x] **Step 1: Add test isolation**

In `tests/conftest.py`, extend the autouse `_clean_cache` fixture: `monkeypatch.setattr(mcp2cli.auth_store, "AUTH_DIR", tmp_path / "auth")` and `monkeypatch.setenv("MCP2CLI_AUTH_DIR", str(tmp_path / "auth"))` (the env var reaches subprocesses).

- [x] **Step 2: Write `tests/_auth_lock_holder.py`**

A script: `argv = [directory, server_url, ready_file, release_file, tokens_json_or_empty]`. It builds `AuthStore(server_url, directory=Path(directory))`, calls `acquire(5)`, touches `ready_file`, polls until `release_file` exists, then, if `tokens_json` is non-empty, saves a record built from it (`AuthRecord.model_validate_json`), releases and exits 0.

- [x] **Step 3: Write the failing tests** in `tests/test_auth_store.py`

```python
URL = "https://as.example.com/mcp"

def _record(**kw):
    base = dict(server_url=URL, client_id="cid",
                tokens=OAuthToken(access_token="AT", token_type="Bearer", refresh_token="RT"),
                expires_at=2000.0)
    return AuthRecord(**{**base, **kw})

def test_roundtrip(tmp_path):
    store = AuthStore(URL, directory=tmp_path / "auth")
    assert store.load() is None
    store.save(_record())
    assert store.load() == _record()

def test_constructor_touches_no_disk(tmp_path):
    AuthStore(URL, directory=tmp_path / "auth")
    assert not (tmp_path / "auth").exists()

@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_modes(tmp_path):
    store = AuthStore(URL, directory=tmp_path / "auth"); store.save(_record())
    assert stat.S_IMODE(store.directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(store.record_path.stat().st_mode) == 0o600

@pytest.mark.parametrize("content", ["", "{", "[]", '{"schema_version": 99, "server_url": "x"}'])
def test_unusable_record_is_absent(tmp_path, content):          # Review Focus 1
    store = AuthStore(URL, directory=tmp_path); store.record_path.write_text(content)
    assert store.load() is None

def test_token_state():
    r = _record()
    assert r.token_state("cid", now=1999.0) is TokenState.VALID
    assert r.token_state("cid", now=2000.0) is TokenState.REFRESHABLE
    assert r.token_state("other", now=1999.0) is TokenState.ABSENT
    assert _record(expires_at=None).token_state("cid", now=9e9) is TokenState.VALID
    no_rt = _record(tokens=OAuthToken(access_token="AT", token_type="Bearer"))
    assert no_rt.token_state("cid", now=2000.0) is TokenState.ABSENT

def test_exit_codes():
    assert AuthFailure.LOGIN_REQUIRED.exit_code == 3
    assert AuthFailure.STORE_NOT_WRITABLE.exit_code == 4
    assert AuthFailure.REFRESH_UNAVAILABLE.exit_code == 5

def test_stale_lock_file_does_not_block(tmp_path):              # Review Focus 2
    store = AuthStore(URL, directory=tmp_path); store.lock_path.write_text("")
    store.acquire(0.5); assert store.holds_lock; store.release(); assert not store.holds_lock

def test_lock_excludes_other_process(tmp_path):
    # start _auth_lock_holder.py, wait for ready_file
    store = AuthStore(URL, directory=tmp_path)
    with pytest.raises(AuthError) as e:
        store.acquire(0.3)
    assert e.value.failure is AuthFailure.LOGIN_REQUIRED
    # touch release_file, wait for holder exit 0
    store.acquire(5); store.release()

@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs POSIX permissions")
def test_is_writable(tmp_path):
    d = tmp_path / "auth"; d.mkdir()
    assert AuthStore(URL, directory=d).is_writable()
    d.chmod(0o500)
    assert not AuthStore(URL, directory=d).is_writable()
    assert AuthStore(URL, directory=d).load() is None
```

- [x] **Step 4: Run, expect failure** (`No module named 'mcp2cli.auth_store'`)

Run: `uv run --system-certs --extra test pytest tests/test_auth_store.py -q`

- [x] **Step 5: Add the dependencies, implement `auth_store.py`**

`OAuthToken` and `OAuthClientInformationFull` come from `mcp.shared.auth`. `load` catches `OSError`, `ValueError` and `pydantic.ValidationError`. `save` writes `record.model_dump_json()`.

- [x] **Step 6: Run, expect pass; run the whole suite**

Run: `uv run --system-certs --extra test pytest -q`

- [x] **Step 7: Commit**

```bash
git add pyproject.toml uv.lock .github src/mcp2cli/auth_store.py tests/test_auth_store.py tests/_auth_lock_holder.py tests/conftest.py
git commit -m "feat(auth): credential store with one atomic record per server and a cross-process lock"
```

---

### Task 3: Provider on the new store, with no side effects at build time

Replaces the storage and the build-time behaviour. Flow locking comes in Task 4; after this task concurrent refresh is still unguarded, but nothing binds a port or writes at build time and `FileTokenStorage` is gone.

**Files:**
- Modify: `src/mcp2cli/__init__.py` (delete `OAUTH_DIR`, `FileTokenStorage`, `_get_cached_redirect_uri`, `_restore_token_expiry_from_sidecar`, the port block `:1489-1519`, the `client.json` write `:1550`; rewrite `build_oauth_provider`)
- Test: `tests/test_oauth.py` (delete `TestFileTokenStorage`, `TestCachedRedirectUriReuse`; re-express the rest)

**Interfaces:**
- Consumes: `AuthStore`, `AuthRecord` from Task 2.
- Produces, in `mcp2cli`:

```python
class RecordTokenStorage:                       # the SDK's TokenStorage protocol
    def __init__(self, store: AuthStore, static_client: OAuthClientInformationFull | None) -> None
    store: AuthStore
    memory_only: bool = False                   # True: writes update an in-memory record only
    async def get_tokens(self) -> OAuthToken | None
    async def set_tokens(self, tokens: OAuthToken) -> None
    async def get_client_info(self) -> OAuthClientInformationFull | None
    async def set_client_info(self, client_info: OAuthClientInformationFull) -> None
    def reload(self) -> None                    # re-read the record from disk
    def clear_grant(self) -> None               # drop tokens and the dynamically registered client, save
    def set_static_client(self, client: OAuthClientInformationFull) -> None
    @property
    def client_id(self) -> str | None           # static client's id, else the record's registered client's id
    @property
    def expires_at(self) -> float | None        # None when get_tokens() would return None
    @property
    def registered_redirect_uri(self) -> str | None   # first redirect URI of the record's registered client
```

`get_tokens` returns `record.tokens_for(self.client_id)`. `get_client_info` returns the static client when there is one, else `record.client`. `set_tokens` stores `expires_at = time.time() + tokens.expires_in` (or `None`) and `client_id`. `set_client_info` persists the client only when there is no static client. The static client and its secret are never written.

`build_oauth_provider` keeps its signature (new parameters arrive in Task 4). Changes:

- It constructs nothing that binds, connects or writes.
- `client_metadata.redirect_uris` at build time is `[--oauth-redirect-uri]` if given, else `[storage.registered_redirect_uri]` if present, else the placeholder `["http://127.0.0.1/callback"]`.
- A new method on the auth-code provider, `async def _prepare_login(self) -> None`. It settles the real redirect URI and starts the listener:
  - explicit `--oauth-redirect-uri`: validated exactly as today; bind its host and port.
  - registered URI present: try to bind its port; on `OSError` call `storage.clear_grant()`, set `context.client_info = None`, and fall through to a new port.
  - otherwise: bind `("127.0.0.1", 0)` and read the assigned port from the socket; URI is `http://127.0.0.1:{port}/callback`.
  - with `manual_callback=True` nothing is bound; the port is the explicit or registered one, else one obtained from `_find_free_port()`.
  - then set `context.client_metadata.redirect_uris = [uri]` and, for a static client, `storage.set_static_client(...)` with the same fields as today's `pre_client_info` and that URI.
- `callback_handler` uses the server created by `_prepare_login`. `_CallbackHandler` and the manual-callback handlers are unchanged.
- `_initialize` loads tokens and client through the storage, then sets `context.token_expiry_time = storage.expires_at`.
- `_handle_refresh_response` keeps its logic (#58 carry-forward, #59 definitive-only wipe) with `storage.clear_grant()` replacing the two `clear_*` calls.
- The client-credentials provider gets the same storage and `_initialize`.

The redirect URI has to be final before the SDK registers a client, and the SDK registers before it calls `redirect_handler`. So `_prepare_login` is called from an `async_auth_flow` override on the auth-code provider: it delegates to `super().async_auth_flow(request)` and, when the response to the resource request (the yielded object is the `request` it was given) is a 401 or a 403, awaits `_prepare_login()` before sending that response on to the SDK generator. Task 4 replaces this override with the full locked flow, which keeps the same call point.

- [x] **Step 1: Write the failing tests**

```python
class TestRecordTokenStorage:
    def test_static_client_never_written(self, tmp_path): ...
        # storage with static client "AgentGateway"/secret "S"; await set_tokens(tok)
        # assert "S" not in store.record_path.read_text(); store.load().client is None
        # store.load().client_id == "AgentGateway"
    def test_tokens_for_other_client_are_absent(self, tmp_path): ...       # Review Focus 4
        # record saved with client_id="old"; storage with static client "new"
        # assert await storage.get_tokens() is None and storage.expires_at is None
    def test_dynamic_client_roundtrip(self, tmp_path): ...
        # no static client; await set_client_info(c); fresh storage returns c
    def test_set_tokens_without_expires_in(self, tmp_path): ...
        # expires_at is None after set_tokens(token without expires_in)
    def test_memory_only_writes_nothing(self, tmp_path): ...
        # memory_only=True; set_tokens; get_tokens returns it; directory does not exist

class TestBuildHasNoSideEffects:
    def test_no_bind_no_write(self, tmp_path, monkeypatch):
        calls = []
        monkeypatch.setattr(mcp2cli.socket, "socket", lambda *a, **k: calls.append(a) or (_ for _ in ()).throw(AssertionError("socket")))
        monkeypatch.setattr(mcp2cli, "HTTPServer", lambda *a, **k: (_ for _ in ()).throw(AssertionError("bind")))
        mcp2cli.build_oauth_provider(URL, client_id="AgentGateway")
        mcp2cli.build_oauth_provider(URL)
        assert not (tmp_path / "auth").exists()

    def test_two_builds_keep_registered_client(self, tmp_path):
        # save a record with a registered client whose redirect is http://127.0.0.1:47811/callback
        # build twice (the old code deleted the client on the second concurrent build)
        # assert store.load().client is not None

class TestPrepareLogin:
    async def test_registered_port_reused_when_free(...)       # redirect_uris == [registered]
    async def test_registered_port_busy_reregisters(...)       # bind the port in the test first; record.client is None after, new port in redirect_uris
    async def test_fresh_port_when_nothing_registered(...)     # redirect_uris[0] port == server.server_address[1]
    async def test_manual_callback_binds_nothing(...)
```

Re-express, keeping every assertion that is about behaviour rather than file layout: `TestRobustOAuthClientProvider`, `TestRobustClientCredentialsProvider`, `TestBuildOAuthProvider`, `TestManualCallbackProvider`, `TestManualCallbackEndToEnd` (issues #50, #54, #57, #58, #59, #71). Where they seeded `tokens.json` / `client.json` / `tokens_meta.json`, seed one `AuthRecord` through `AuthStore.save`. Where they asserted files were kept or removed, assert on `store.load()`.

- [x] **Step 2: Run, expect failure**

Run: `uv run --system-certs --extra test pytest tests/test_oauth.py -q`

- [x] **Step 3: Implement as specified above**

- [x] **Step 4: Run the whole suite, expect pass**

Run: `uv run --system-certs --extra test pytest -q`
Also: `grep -n "FileTokenStorage\|OAUTH_DIR\|tokens_meta\|_get_cached_redirect_uri\|_restore_token_expiry" -r src tests` prints nothing.

- [x] **Step 5: Commit**

```bash
git add src/mcp2cli/__init__.py tests/test_oauth.py
git commit -m "refactor(oauth): provider on the record store; nothing bound or written when building it"
```

---

### Task 4: Locked auth flow

**Files:**
- Modify: `src/mcp2cli/__init__.py` (provider classes, `build_oauth_provider` signature)
- Test: `tests/test_oauth.py`

**Interfaces:**
- Consumes: `RecordTokenStorage`, `_prepare_login` (Task 3); `AuthStore.acquire/release/is_writable`, `AuthError`, `AuthFailure` (Task 2).
- Produces:

```python
LOCK_WAIT_NONINTERACTIVE = 30.0
LOCK_WAIT_INTERACTIVE = 330.0

def build_oauth_provider(server_url, *, ..., interactive: bool, login_hint: str) -> httpx.Auth
```

`interactive` and `login_hint` are required keyword arguments. Both provider classes gain the flow wrapper below through one shared mixin, `_LockedAuthFlow`, with a class attribute `needs_user: bool` (`True` for authorization code, `False` for client credentials).

Messages (exact):
- login required: `login required for {server_url}. Run: {login_hint}`
- store not writable: `cannot write OAuth credentials to {directory}; allow writes to it or set MCP2CLI_AUTH_DIR. Stored credentials were left untouched.`
- refresh unavailable: `token refresh for {server_url} failed temporarily (HTTP {status}); stored credentials were kept, retry later`

The mixin overrides `async_auth_flow` (present on both SDK majors; on 2.x it is the driver around `_auth_flow`). This is the algorithm; `resource request` means the generator yielded the very `request` object it was given:

```python
async def async_auth_flow(self, request):
    storage, store = self.context.storage, self.context.storage.store
    adopted = refreshed = False
    try:
        while True:
            storage.reload(); await self._initialize()
            sent = self.context.current_tokens
            if not self.context.is_token_valid() and self.context.can_refresh_token():
                await self._lock_for_change()          # may raise AuthError
                storage.reload(); await self._initialize()
                sent = self.context.current_tokens      # another process may have refreshed
            restart = False
            gen = super().async_auth_flow(request)
            try:
                outgoing = await gen.__anext__()
                while True:
                    response = yield outgoing
                    if outgoing is request and response.status_code == 401:
                        await self._lock_for_change()
                        storage.reload()
                        on_disk = await storage.get_tokens()
                        if not adopted and on_disk is not None and on_disk != sent:
                            adopted = restart = True                     # someone else already fixed it
                        elif not refreshed and on_disk is not None and on_disk.refresh_token:
                            refreshed = restart = True                   # one refresh attempt
                            self._force_expired = True
                        elif self.needs_user and not self.interactive:
                            raise AuthError(AuthFailure.LOGIN_REQUIRED, ...)
                        elif self.needs_user:
                            await self._prepare_login()
                    if restart:
                        break
                    outgoing = await gen.asend(response)
            except StopAsyncIteration:
                return
            finally:
                await gen.aclose()
            request.headers.pop("Authorization", None)
    finally:
        store.release()
```

- `_force_expired`: while the flag is set, `_initialize` sets `context.token_expiry_time = 0` so the SDK's own refresh branch runs. `_handle_refresh_response` clears the flag.
- `_handle_refresh_response` also records a non-definitive failure as `self._refresh_unavailable = response.status_code`. In the 401 branch above, before the `needs_user` checks, a set `_refresh_unavailable` raises `AuthError(REFRESH_UNAVAILABLE, ...)`: a temporary token-endpoint failure must not be reported as "login required", and must not open a browser.
- `_lock_for_change()`: returns at once if the lock is held. If `storage.memory_only`, returns. If `not store.is_writable()`: for `needs_user=False` set `storage.memory_only = True` and return; otherwise raise `AuthError(STORE_NOT_WRITABLE, ...)`. Otherwise `await anyio.to_thread.run_sync(store.acquire, LOCK_WAIT_INTERACTIVE if self.interactive else LOCK_WAIT_NONINTERACTIVE)`.
- Remove the interim `_prepare_login` call from `redirect_handler`. `redirect_handler` raises `AuthError(LOGIN_REQUIRED, ...)` when `not self.interactive`, as a backstop for paths that reach it without a 401 on the resource request (403 scope step-up).
- A 403 `insufficient_scope` response is passed to the SDK unchanged after `_lock_for_change()` and, when interactive, `_prepare_login()`.

- [x] **Step 1: Write a flow-driving test helper** in `tests/test_oauth.py`

`async def drive(provider, request, responder) -> list`: iterates `provider.async_auth_flow(request)`, answers each yielded request with `responder(yielded)` and returns the yielded requests in order. `responder` builds responses with the existing `_token_endpoint_response` style helper.

- [x] **Step 2: Write the failing tests**

```python
class TestLockedAuthFlow:
    # every test seeds one AuthRecord and builds with interactive=False, login_hint="mcp-x --auth-login" unless stated

    async def test_valid_token_takes_no_lock_and_writes_nothing(...)
        # record valid; drive -> one request, "Bearer AT"; store.lock_path does not exist;
        # record file bytes unchanged
    async def test_expired_token_refreshes_under_lock(...)
        # responder asserts store.holds_lock at the token request; after: record has new tokens, lock released
    async def test_waiter_adopts_token_refreshed_by_other_process(...)
        # record expired; start tests/_auth_lock_holder.py with a fresh-token record to write;
        # drive in parallel; touch release_file; yielded == [resource request with the holder's access token]
        # i.e. no token-endpoint request at all
    async def test_401_on_unexpired_token_tries_refresh_once(...)
        # record valid with RT; resource -> 401, token endpoint -> 200 new tokens, resource -> 200
        # yielded kinds == [resource, token, resource]; second resource carries the new token
    async def test_401_without_expires_in_still_refreshes(...)          # Review Focus 3
        # same with expires_at=None
    async def test_401_after_other_process_rotated_adopts_without_refresh(...)
        # responder rewrites the record with new tokens before answering 401
        # yielded kinds == [resource, resource]
    async def test_login_needed_noninteractive_fails_fast(...)
        # no record; resource -> 401; raises AuthError LOGIN_REQUIRED with message
        # "login required for https://as.example.com/mcp. Run: mcp-x --auth-login"
        # yielded == [resource] (no discovery, no registration); lock released
    async def test_refresh_definitively_rejected_then_login_required(...)
        # expired; token endpoint -> 400 invalid_grant; resource -> 401; AuthError LOGIN_REQUIRED;
        # store.load() has no tokens
    async def test_transient_refresh_failure_keeps_record(...)           # issue #59
        # expired; token endpoint -> 503; resource (sent without a token) -> 401
        # raises AuthError REFRESH_UNAVAILABLE, even with interactive=True; record bytes unchanged;
        # _prepare_login not called
    async def test_expired_on_readonly_store_sends_no_refresh(...)       # skip unless POSIX non-root
        # directory chmod 0500; AuthError STORE_NOT_WRITABLE; yielded == []; record bytes unchanged
    async def test_valid_token_on_readonly_store_works(...)
        # directory chmod 0500; one request with Bearer
    async def test_lock_timeout_is_login_required(...)
        # monkeypatch LOCK_WAIT_NONINTERACTIVE = 0.3; holder process holds the lock; expired record
    async def test_exception_during_login_releases_lock_and_keeps_record(...)   # Review Focus 5
        # interactive=True; _prepare_login patched to raise KeyboardInterrupt;
        # after: not store.holds_lock; a second AuthStore can acquire(0.5); record bytes unchanged
    async def test_interactive_login_prepares_before_registration(...)
        # interactive=True, no record; record order of calls: _prepare_login happens before the
        # first request to a registration or authorization endpoint

class TestClientCredentialsLockedFlow:
    async def test_readonly_store_fetches_in_memory(...)
        # directory chmod 0500; expired/no record; flow completes with a Bearer; nothing written
    async def test_never_raises_login_required(...)
```

One sandbox test, the end-to-end proof of the spec's second goal:

```python
@pytest.mark.skipif(sys.platform != "darwin" or not shutil.which("sandbox-exec"), reason="macOS seatbelt")
def test_valid_token_in_sandbox_without_writes_or_listen(tmp_path):
    # save a valid record; run a child python under
    #   sandbox-exec -p '(version 1)(allow default)(deny network-bind)(deny file-write* (subpath "<auth dir>"))'
    # the child builds the provider (client_id="AgentGateway"), drives the flow to its first yielded
    # request and prints its Authorization header
    # assert returncode == 0 and stdout.strip() == "Bearer AT"
```

- [x] **Step 3: Run, expect failure**

Run: `uv run --system-certs --extra test pytest tests/test_oauth.py -q`

- [x] **Step 4: Implement the mixin and wire it into both providers**

Update every existing `build_oauth_provider(...)` call in `src` and `tests` for the two new required arguments; in `_setup_oauth` pass `interactive=True, login_hint=""` as placeholders that Task 5 replaces.

- [x] **Step 5: Run the whole suite on the installed SDK, then on the floor**

Run: `uv run --system-certs --extra test pytest -q`
Run: `uv run --system-certs --extra test --with "mcp==1.26.0" pytest tests/test_oauth.py tests/test_auth_store.py -q`
Run: `uv run --system-certs --extra test --with "mcp>=2,<3" pytest tests/test_oauth.py tests/test_auth_store.py -q`
Expected: all pass on all three.

- [x] **Step 6: Commit**

```bash
git add src/mcp2cli/__init__.py tests/test_oauth.py
git commit -m "fix(oauth): refresh and login under a cross-process lock; fail fast when the user must act"
```

---

### Task 5: Flags, login hint, exit codes, docs

**Files:**
- Modify: `src/mcp2cli/__init__.py` (pre-parser near `:5359`, `_setup_oauth` `:5479`, `_main_impl` `:5899`, `main` `:5200`, `_run_mcp_clean` `:3617`, bake argv builder `:2757` and `_SECRET_BAKE_FIELDS` area)
- Modify: `README.md`
- Test: `tests/test_oauth.py`, `tests/test_bake.py`

**Interfaces:**
- Consumes: everything above.
- Produces:

```python
def _oauth_server_url(pre_args) -> str | None            # extracted from _setup_oauth, same rules
def _login_hint(pre_args, bake_name: str | None) -> str
def _is_interactive(pre_args) -> bool                    # auth_login or oauth_manual_callback or (stdin and stderr are ttys)
async def auth_probe(provider, url: str) -> None         # create_mcp_http_client(auth=provider); client.stream("GET", url); read status only
def _exit_auth_error(err: AuthError) -> NoReturn         # print(f"Error: {err.message}", file=sys.stderr); sys.exit(err.failure.exit_code)
```

Flags `--auth-login`, `--auth-status`, `--auth-logout`: `store_true`, mutually exclusive, each requires OAuth to be enabled for the invocation (otherwise `Error: --auth-* flags require --oauth`, exit 1). Handled in `_main_impl` right after `_setup_oauth`, before session operations; they never fetch tool lists and are never stored by `bake`.

- `--auth-login`: `anyio.run(auth_probe, provider, url)` with `interactive=True`. Any HTTP status other than 401 from the probe is success: print `logged in: {url}` to stderr, exit 0.
- `--auth-status`: no provider flow, no network. Print one word to stdout, the `TokenState` value for the client id in use. Exit 0 for `valid` and `refreshable`, 3 for `absent`.
- `--auth-logout`: `AuthStore(url).delete()`; print `logged out: {url}` to stderr; exit 0 whether or not a record existed.

`_login_hint`, in order:
1. `f"{os.environ['MCP2CLI_COMMAND']} --auth-login"` when the variable is set and non-empty.
2. `f"mcp2cli @{bake_name} --auth-login"` for a baked invocation (`main` passes the name it parsed from the `@name` argument down to `_main_impl`).
3. `shlex.join(["mcp2cli", <source flag and value>, "--oauth", <oauth flags as the user typed them>, "--auth-login"])`. Source is `--mcp URL`, `--graphql URL`, or `--spec X` plus `--base-url Y` when given. OAuth flags included when set: `--oauth-client-id`, `--oauth-client-secret`, `--oauth-scope`, `--oauth-redirect-uri`, `--oauth-flow` (when not `auto`), `--oauth-manual-callback`. Values are the raw strings before `resolve_secret`; a `--oauth-client-secret` that does not start with `env:` or `file:` is replaced by the literal `<client-secret>`.

`_run_mcp_clean`: when any leaf from `_exc_leaves(exc)` is an `AuthError`, call `_exit_auth_error` with it before the generic branch. The `--auth-login` path catches `AuthError` the same way.

- [x] **Step 1: Write the failing tests**

```python
class TestLoginHint:
    def test_wrapper_command_wins(monkeypatch)          # MCP2CLI_COMMAND=mcp-jira -> "mcp-jira --auth-login"
    def test_baked_name()                               # -> "mcp2cli @petstore --auth-login"
    def test_raw_flags()                                # --mcp https://h/mcp --oauth --oauth-client-id AgentGateway
        # -> "mcp2cli --mcp https://h/mcp --oauth --oauth-client-id AgentGateway --auth-login"
    def test_literal_secret_is_masked()                 # "--oauth-client-secret '<client-secret>'" in hint; "hunter2" not in hint
    def test_secret_reference_is_kept()                 # env:SECRET appears verbatim
    def test_spec_with_base_url()

class TestAuthFlags:   # through mcp2cli.main(argv) with capsys, SystemExit codes
    def test_status_absent_exits_3_and_prints_absent()
    def test_status_valid_exits_0()
    def test_status_refreshable_exits_0()
    def test_status_makes_no_network_call()             # httpx / SDK client factory patched to raise
    def test_logout_deletes_record_and_is_idempotent()
    def test_flags_require_oauth()                      # exit 1
    def test_flags_are_mutually_exclusive()             # exit 2 (argparse)
    def test_login_forces_interactive_without_tty()     # build_oauth_provider spied: interactive is True
    def test_noninteractive_call_exits_3_with_hint(monkeypatch, capsys)
        # stdin/stderr not ttys, no record, MCP2CLI_COMMAND=mcp-jira, the flow raises LOGIN_REQUIRED
        # exit code 3; stderr == "Error: login required for https://h/mcp. Run: mcp-jira --auth-login\n"
    def test_store_not_writable_exits_4()

# tests/test_bake.py
def test_auth_flags_are_not_baked()
```

- [x] **Step 2: Run, expect failure**

Run: `uv run --system-certs --extra test pytest tests/test_oauth.py tests/test_bake.py -q`

- [x] **Step 3: Implement**

- [x] **Step 4: Update `README.md`**

In the OAuth section (`:59-125`) and the options list (`:423-431`): credentials live in `~/.local/state/mcp2cli/auth/` (`MCP2CLI_AUTH_DIR`), one file per server, owner-only; the three flags; exit codes 3, 4 and 5 and what each means; `MCP2CLI_COMMAND` for wrappers; a sandbox note (allow writes to the auth directory; without it calls work until the token expires, then exit 4); an upgrade note that each server needs one new login and that `~/.cache/mcp2cli/oauth/` should be deleted by hand because it holds world-readable tokens from older versions. Remove the statement that tokens persist in `~/.cache/mcp2cli/oauth/`.

- [x] **Step 5: Run the whole suite on all three SDK pins**

Run: `uv run --system-certs --extra test pytest -q`
Run: `uv run --system-certs --extra test --with "mcp==1.26.0" pytest -q`
Run: `uv run --system-certs --extra test --with "mcp>=2,<3" pytest -q`

- [x] **Step 6: Commit**

```bash
git add src/mcp2cli/__init__.py README.md tests/test_oauth.py tests/test_bake.py
git commit -m "feat(oauth): --auth-login/--auth-status/--auth-logout, login hint and dedicated exit codes"
```

---

## After the last task (needs the user)

These cannot be automated and are not part of any task's tests:

1. Install the branch build and log in once per server with the real SSO (`mcp-jira --auth-login`, ...).
2. Run several calls to one server in parallel from an agent and confirm no browser window appears.
3. With the user's consent, outside this repository: `~/.local/shims/mcpx` exports `MCP2CLI_COMMAND="mcp-$name"`; the global agent instructions name `--auth-login` for re-login; Codex gets write access to the auth directory; the old `~/.cache/mcp2cli/oauth/` is removed.
