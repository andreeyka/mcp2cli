"""Tests for OAuth support."""

import io
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.request import ProxyHandler, build_opener

import pytest

import mcp2cli


def _sdk_httpx():
    """The httpx flavour the installed SDK is built on (v2 uses httpx2)."""
    from mcp.shared import _httpx_utils

    return getattr(_httpx_utils, "httpx2", None) or _httpx_utils.httpx


def _token_endpoint_response(status_code, body=b""):
    """A real response of the httpx flavour the installed SDK reads.

    The SDK's refresh handling does more than look at ``status_code`` and
    ``aread()``: its log line appends ``redirect_note(response)``, which
    reaches for ``response.next_request``. A two-attribute stub therefore
    raises AttributeError on every SDK carrying that diagnostic, so hand the
    provider the type it actually expects.
    """
    httpx = _sdk_httpx()
    return httpx.Response(
        status_code,
        content=body,
        request=httpx.Request("POST", "https://example.com/oauth/token"),
    )


def _code_state(result):
    """Normalize a callback_handler result across SDK majors.

    v1 returns a plain ``(code, state)`` tuple; v2 returns an
    ``AuthorizationCodeResult`` model.
    """
    if isinstance(result, tuple):
        return result
    return (result.code, result.state)


def _sdk_carries_iss():
    """Whether the installed SDK's callback contract can carry an issuer.

    Asked of the SDK directly, never of ``_authorization_code_result``: if that
    helper regressed to a tuple (or dropped ``iss``) under v2, the issuer
    assertions must fail, not quietly switch themselves off.
    """
    try:
        from mcp.shared.auth import AuthorizationCodeResult
    except ImportError:  # v1 hands back a plain (code, state) tuple
        return False
    return "iss" in AuthorizationCodeResult.model_fields


_SDK_CARRIES_ISS = _sdk_carries_iss()
# The simulated browser only sends redirects to the test's loopback listener.
# System proxies may intercept IPv6 even when they bypass 127.0.0.1.
_LOOPBACK_BROWSER = build_opener(ProxyHandler({}))


@contextmanager
def _listening_socket(host="127.0.0.1"):
    """Hold a loopback port the way another process would; yield its number."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        s.listen()
        yield s.getsockname()[1]


@contextmanager
def _parallel_login_listener(host="127.0.0.1"):
    """Hold a loopback port the way a parallel mcp2cli login would; yield its number.

    Unlike a plain socket, this one binds with mcp2cli's own options, so on
    Windows it is the case SO_REUSEADDR on both sides would silently share.
    """
    server = mcp2cli._CallbackHTTPServer(host, 0)
    try:
        yield server.server_address[1]
    finally:
        server.server_close()


def _port_bindable(host, port):
    """Whether the next login's listener can bind *port*.

    Probed with that listener itself: a probe with other bind options answers
    a different question (on Windows SO_REUSEADDR binds over a live listener;
    on POSIX a bare bind fails while the last login's connection is in
    TIME_WAIT).
    """
    try:
        mcp2cli._CallbackHTTPServer(host, port).server_close()
    except OSError:
        return False
    return True


# A busy callback port must be detected whoever holds it. The parallel login
# matters on Windows: there SO_REUSEADDR on both sockets shares the port.
_BUSY_PORT_OCCUPANTS = pytest.mark.parametrize(
    "occupy",
    [_listening_socket, _parallel_login_listener],
    ids=["foreign-listener", "parallel-login"],
)


def _ipv6_loopback_available():
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.bind(("::1", 0))
    except OSError:
        return False
    return True


class TestResolveSecret:
    """Tests for resolve_secret helper."""

    def test_literal_value(self):
        assert mcp2cli.resolve_secret("my-secret") == "my-secret"

    def test_env_prefix(self, monkeypatch):
        monkeypatch.setenv("TEST_SECRET_VAR", "from-env")
        assert mcp2cli.resolve_secret("env:TEST_SECRET_VAR") == "from-env"

    def test_env_prefix_missing_var(self, monkeypatch):
        monkeypatch.delenv("NONEXISTENT_VAR_12345", raising=False)
        with pytest.raises(SystemExit):
            mcp2cli.resolve_secret("env:NONEXISTENT_VAR_12345")

    def test_file_prefix(self, tmp_path):
        secret_file = tmp_path / "secret.txt"
        secret_file.write_text("file-secret\n")
        assert mcp2cli.resolve_secret(f"file:{secret_file}") == "file-secret"

    def test_file_prefix_missing_file(self):
        with pytest.raises(SystemExit):
            mcp2cli.resolve_secret("file:/nonexistent/path/secret.txt")

    def test_file_prefix_strips_trailing_newline(self, tmp_path):
        secret_file = tmp_path / "secret.txt"
        secret_file.write_text("no-newline")
        assert mcp2cli.resolve_secret(f"file:{secret_file}") == "no-newline"


URL = "https://example.com/mcp"
REGISTERED_URI = "http://127.0.0.1:47811/callback"
LOGIN_HINT = "mcp-x --auth-login"


def _tokens(**overrides):
    from mcp.shared.auth import OAuthToken

    fields = {
        "access_token": "AT",
        "token_type": "Bearer",
        "refresh_token": "RT",
        "expires_in": 3600,
    }
    return OAuthToken(**{**fields, **overrides})


def _registered_client(client_id="dcr-id", redirect_uri=REGISTERED_URI):
    from mcp.shared.auth import OAuthClientInformationFull

    return OAuthClientInformationFull(client_id=client_id, redirect_uris=[redirect_uri])


def _static_client(client_id="AgentGateway", client_secret=None):
    from mcp.shared.auth import OAuthClientInformationFull

    return OAuthClientInformationFull(
        client_id=client_id,
        client_secret=client_secret,
        redirect_uris=["http://127.0.0.1/callback"],
    )


def _store(url=URL):
    from mcp2cli.auth_store import AuthStore

    return AuthStore(url)


def _seed(url=URL, **fields):
    """Save one record for *url* and return its store."""
    from mcp2cli.auth_store import AuthRecord

    store = _store(url)
    fields.setdefault("discovery", {})
    store.save(AuthRecord(server_url=url, **fields))
    return store


def _redirect_uris(provider):
    return [str(u) for u in provider.context.client_metadata.redirect_uris]


def _initialize(provider):
    import anyio

    anyio.run(provider._initialize)


def _build(*args, interactive=False, login_hint=LOGIN_HINT, **kwargs):
    """``build_oauth_provider`` with the non-interactive defaults most tests use."""
    return mcp2cli.build_oauth_provider(
        *args, interactive=interactive, login_hint=login_hint, **kwargs
    )


def _no_http_server(*args, **kwargs):
    raise AssertionError("must not bind a local HTTP server")


class TestRecordTokenStorage:
    """The SDK's TokenStorage, backed by one AuthRecord per server."""

    def test_static_client_never_written(self):
        import anyio

        store = _store()
        storage = mcp2cli.RecordTokenStorage(
            store,
            _static_client("AgentGateway", client_secret="S"),
            grant_type="authorization_code",
        )

        async def _drive():
            await storage.set_client_info(_static_client("AgentGateway", "S"))
            await storage.set_tokens(_tokens())

        anyio.run(_drive)

        assert "S" not in store.record_path.read_text()
        record = store.load()
        assert record.client is None
        assert record.client_id == "AgentGateway"
        assert record.tokens.access_token == "AT"

    def test_tokens_for_other_client_are_absent(self):
        import anyio

        _seed(client_id="old", tokens=_tokens(), expires_at=time.time() + 600)
        storage = mcp2cli.RecordTokenStorage(
            _store(), _static_client("new"), grant_type="authorization_code"
        )

        assert anyio.run(storage.get_tokens) is None
        assert storage.expires_at is None

    @pytest.mark.parametrize(
        "stored, used",
        [
            ("authorization_code", "client_credentials"),
            ("client_credentials", "authorization_code"),
        ],
    )
    def test_tokens_from_the_other_grant_are_absent(self, stored, used):
        """One client id may run both grants; neither uses the other's token."""
        import anyio

        _seed(
            client_id="AgentGateway", grant_type=stored,
            tokens=_tokens(), expires_at=time.time() + 600,
        )
        storage = mcp2cli.RecordTokenStorage(
            _store(), _static_client("AgentGateway", "S"), grant_type=used
        )

        assert anyio.run(storage.get_tokens) is None
        assert storage.expires_at is None
        assert storage.discovery is None

    def test_record_from_before_grant_type_stays_usable(self):
        """Records written before grant_type existed keep their login."""
        import anyio

        _seed(client_id="AgentGateway", tokens=_tokens(), expires_at=time.time() + 600)
        storage = mcp2cli.RecordTokenStorage(
            _store(), _static_client("AgentGateway"), grant_type="authorization_code"
        )

        assert anyio.run(storage.get_tokens).access_token == "AT"

    @pytest.mark.parametrize("grant", ["authorization_code", "client_credentials"])
    def test_saved_tokens_record_their_grant(self, grant):
        import anyio

        storage = mcp2cli.RecordTokenStorage(
            _store(), _static_client("AgentGateway", "S"), grant_type=grant
        )
        anyio.run(storage.set_tokens, _tokens())

        assert _store().load().grant_type == grant

    def test_machine_grant_does_not_use_user_token_for_same_client(self):
        """--oauth-client-id with a secret picks client credentials; a user
        login stored for that client id must not be sent instead."""
        import anyio

        _seed(
            client_id="AgentGateway", grant_type="authorization_code",
            tokens=_tokens(access_token="USER-AT"), expires_at=time.time() + 600,
        )
        provider = _build(URL, client_id="AgentGateway", client_secret="S")

        assert anyio.run(provider.context.storage.get_tokens) is None

    def test_user_login_does_not_use_machine_token_for_same_client(self):
        import anyio

        _seed(
            client_id="AgentGateway", grant_type="client_credentials",
            tokens=_tokens(access_token="MACHINE-AT"), expires_at=time.time() + 600,
        )
        provider = _build(
            URL, client_id="AgentGateway", client_secret="S",
            flow="authorization_code",
        )

        assert anyio.run(provider.context.storage.get_tokens) is None

    def test_dynamic_client_roundtrip(self):
        import anyio

        storage = mcp2cli.RecordTokenStorage(_store(), None, grant_type="authorization_code")
        anyio.run(storage.set_client_info, _registered_client())

        fresh = mcp2cli.RecordTokenStorage(_store(), None, grant_type="authorization_code")
        assert anyio.run(fresh.get_client_info) == _registered_client()
        assert fresh.client_id == "dcr-id"
        assert fresh.registered_redirect_uri == REGISTERED_URI

    def test_set_tokens_records_absolute_expiry(self):
        """Issue #50: the absolute expiry survives into the next process."""
        import anyio

        storage = mcp2cli.RecordTokenStorage(_store(), None, grant_type="authorization_code")
        before = time.time()
        anyio.run(storage.set_tokens, _tokens(expires_in=3600))
        after = time.time()

        fresh = mcp2cli.RecordTokenStorage(_store(), None, grant_type="authorization_code")
        assert before + 3600 <= fresh.expires_at <= after + 3600

    def test_set_tokens_without_expires_in(self):
        import anyio

        _seed(tokens=_tokens(), expires_at=1.0)
        storage = mcp2cli.RecordTokenStorage(_store(), None, grant_type="authorization_code")
        anyio.run(storage.set_tokens, _tokens(expires_in=None))

        assert storage.expires_at is None
        assert _store().load().expires_at is None

    def test_memory_only_writes_nothing(self, tmp_path):
        import anyio

        storage = mcp2cli.RecordTokenStorage(_store(), None, grant_type="authorization_code")
        storage.memory_only = True

        async def _drive():
            await storage.set_client_info(_registered_client())
            await storage.set_tokens(_tokens(access_token="in-memory"))
            return await storage.get_tokens()

        assert anyio.run(_drive).access_token == "in-memory"
        storage.clear_grant()
        assert not (tmp_path / "auth").exists()

    def test_clear_grant_drops_tokens_and_registered_client(self):
        import anyio

        store = _seed(
            client_id="dcr-id",
            client=_registered_client(),
            tokens=_tokens(),
            expires_at=time.time() + 600,
        )
        storage = mcp2cli.RecordTokenStorage(store, None, grant_type="authorization_code")
        storage.clear_grant()

        record = store.load()
        assert (record.client, record.tokens, record.expires_at) == (None, None, None)
        assert record.discovery is None
        assert anyio.run(storage.get_tokens) is None
        assert anyio.run(storage.get_client_info) is None

    def test_reload_reads_what_another_process_saved(self):
        import anyio

        storage = mcp2cli.RecordTokenStorage(_store(), None, grant_type="authorization_code")
        assert anyio.run(storage.get_tokens) is None
        _seed(tokens=_tokens(access_token="from-elsewhere"))

        storage.reload()
        assert anyio.run(storage.get_tokens).access_token == "from-elsewhere"

    def test_reload_keeps_memory_only_record(self):
        """A read-only store keeps the token fetched in memory: the flow
        reloads on every pass and must not drop it."""
        import anyio

        storage = mcp2cli.RecordTokenStorage(_store(), None, grant_type="authorization_code")
        storage.memory_only = True
        anyio.run(storage.set_tokens, _tokens(access_token="in-memory"))
        _seed(tokens=_tokens(access_token="on-disk"))

        storage.reload()
        assert anyio.run(storage.get_tokens).access_token == "in-memory"

    def test_static_client_replaced_by_set_static_client(self):
        import anyio

        storage = mcp2cli.RecordTokenStorage(
            _store(), _static_client("first"), grant_type="authorization_code"
        )
        storage.set_static_client(_static_client("second"))

        assert storage.client_id == "second"
        assert anyio.run(storage.get_client_info).client_id == "second"


class TestBuildHasNoSideEffects:
    """Building a provider binds, connects and writes nothing."""

    def test_no_bind_no_write(self, tmp_path, monkeypatch):
        calls = []
        monkeypatch.setattr(
            mcp2cli.socket,
            "socket",
            lambda *a, **k: calls.append(a)
            or (_ for _ in ()).throw(AssertionError("socket")),
        )
        monkeypatch.setattr(
            mcp2cli,
            "_CallbackHTTPServer",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("bind")),
        )
        _build(URL, client_id="AgentGateway")
        _build(URL)
        _build(URL, manual_callback=True)
        _build(URL, redirect_uri="http://localhost:19876/callback")
        _build(URL, client_id="id", client_secret="secret")
        assert calls == []
        assert not (tmp_path / "auth").exists()

    def test_two_builds_keep_registered_client(self):
        """The old code deleted the client when a second, concurrent build
        found the first one's callback port busy."""
        store = _seed(client_id="dcr-id", client=_registered_client(), tokens=_tokens())

        first = _build(URL)
        second = _build(URL)

        assert store.load().client is not None
        assert _redirect_uris(first) == _redirect_uris(second) == [REGISTERED_URI]


class TestCallbackServerBindOptions:
    """The callback listener's bind options, checked for both platforms anywhere.

    HTTPServer sets SO_REUSEADDR. On POSIX that only lets a port in TIME_WAIT
    be rebound, which the cached callback port needs. On Windows it lets a
    socket bind a port another one is listening on, so a busy port would go
    unnoticed and the redirect could reach the other listener; there the port
    must be held with SO_EXCLUSIVEADDRUSE instead. The real-socket tests above
    only see the semantics of the platform they run on, so the selection is
    pinned here against a socket stub.
    """

    class _SocketStub:
        def __init__(self, family, kind):
            self.family = family
            self.options = {}
            self.address = None

        def setsockopt(self, level, option, value):
            self.options[(level, option)] = value

        def bind(self, address):
            self.address = address

        def getsockname(self):
            return self.address

        def listen(self, backlog):
            pass

        def close(self):
            pass

    @pytest.fixture
    def bind(self, monkeypatch):
        """Construct the listener on a stub socket; return the stub."""
        monkeypatch.setattr(socket, "socket", self._SocketStub)

        def _bind(host):
            server = mcp2cli._CallbackHTTPServer(host, 5311)
            server.server_close()
            return server.socket

        return _bind

    @pytest.mark.parametrize(
        ("host", "family"),
        [("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)],
        ids=["ipv4", "ipv6"],
    )
    def test_windows_holds_the_port_exclusively(self, bind, monkeypatch, host, family):
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", -5)
        monkeypatch.setattr(socket, "SO_EXCLUSIVEADDRUSE", exclusive, raising=False)
        monkeypatch.setattr(mcp2cli, "IS_WINDOWS", True)

        stub = bind(host)

        assert stub.family == family
        assert stub.address == (host, 5311)
        assert stub.options == {(socket.SOL_SOCKET, exclusive): 1}

    @pytest.mark.parametrize(
        ("host", "family"),
        [("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)],
        ids=["ipv4", "ipv6"],
    )
    def test_posix_reuses_a_time_wait_port(self, bind, monkeypatch, host, family):
        monkeypatch.setattr(mcp2cli, "IS_WINDOWS", False)

        stub = bind(host)

        assert stub.family == family
        assert stub.address == (host, 5311)
        assert stub.options == {(socket.SOL_SOCKET, socket.SO_REUSEADDR): 1}


class TestPrepareLogin:
    """_prepare_login settles the redirect URI and starts the listener."""

    @staticmethod
    def _prepare(provider):
        import anyio

        anyio.run(provider._prepare_login)
        return provider

    def test_registered_port_reused_when_free(self):
        """Issue #54: a dynamically registered client keeps its redirect URI."""
        port = mcp2cli._find_free_port()
        registered = f"http://127.0.0.1:{port}/callback"
        store = _seed(client_id="dcr-id", client=_registered_client(redirect_uri=registered))

        provider = self._prepare(_build(URL))
        try:
            assert _redirect_uris(provider) == [registered]
            assert provider._listener.server_address[1] == port
            assert store.load().client is not None
        finally:
            provider._close_listener()

    @_BUSY_PORT_OCCUPANTS
    def test_registered_port_busy_reregisters(self, occupy):
        with occupy() as taken:
            registered = f"http://127.0.0.1:{taken}/callback"
            store = _seed(
                client_id="dcr-id",
                client=_registered_client(redirect_uri=registered),
                tokens=_tokens(),
            )
            provider = _build(URL)
            _initialize(provider)
            assert provider.context.client_info is not None
            self._prepare(provider)
            try:
                record = store.load()
                assert record.client is None
                assert record.tokens is None
                assert provider.context.client_info is None
                (uri,) = _redirect_uris(provider)
                assert uri != registered
                assert uri == f"http://127.0.0.1:{provider._listener.server_address[1]}/callback"
            finally:
                provider._close_listener()

    @_BUSY_PORT_OCCUPANTS
    @pytest.mark.parametrize("client_id", [None, "fixed-client-id"])
    def test_busy_explicit_port_keeps_credentials(self, client_id, occupy):
        with occupy() as port:
            uri = f"http://127.0.0.1:{port}/callback"
            store = _seed(client_id="dcr-id", client=_registered_client(redirect_uri=uri))
            before = _bytes(store)
            provider = _build(URL, client_id=client_id, redirect_uri=uri)
            with pytest.raises(mcp2cli.OAuthCallbackPortInUseError, match=str(port)):
                self._prepare(provider)
            assert _bytes(store) == before

    def test_callback_timeout_closes_listener(self, monkeypatch):
        import anyio

        provider = self._prepare(_build(URL))
        listener = provider._listener
        port = listener.server_address[1]
        monkeypatch.setattr(listener.done, "wait", lambda timeout: False)
        with pytest.raises(TimeoutError):
            anyio.run(provider.context.callback_handler)
        assert _port_bindable("127.0.0.1", port)

    def test_listen_denied_keeps_the_grant(self, monkeypatch):
        """A sandbox that forbids listening is not a busy port: the
        registered client and its refresh token must survive."""
        import errno

        import anyio

        store = _seed(
            client_id="dcr-id", client=_registered_client(), tokens=_tokens()
        )
        before = _bytes(store)

        def deny(host, port):
            raise PermissionError(errno.EACCES, "listen denied")

        monkeypatch.setattr(mcp2cli, "_CallbackHTTPServer", deny)
        provider = _build(URL)
        _initialize(provider)

        with pytest.raises(PermissionError):
            anyio.run(provider._prepare_login)

        assert _bytes(store) == before
        assert provider.context.client_info is not None

    def test_fresh_port_when_nothing_registered(self):
        provider = self._prepare(_build(URL))
        try:
            port = provider._listener.server_address[1]
            assert _redirect_uris(provider) == [f"http://127.0.0.1:{port}/callback"]
        finally:
            provider._close_listener()

    def test_explicit_redirect_binds_its_port_and_beats_registered(self):
        port = mcp2cli._find_free_port()
        explicit = f"http://localhost:{port}/oauth/callback"
        _seed(client_id="dcr-id", client=_registered_client())

        provider = self._prepare(
            _build(URL, redirect_uri=explicit)
        )
        try:
            assert _redirect_uris(provider) == [explicit]
            assert provider._listener.server_address[1] == port
        finally:
            provider._close_listener()

    def test_manual_callback_binds_nothing(self, monkeypatch):
        monkeypatch.setattr(mcp2cli, "_CallbackHTTPServer", _no_http_server)
        monkeypatch.setattr(mcp2cli, "_find_free_port", lambda: 45678)

        provider = self._prepare(
            _build(URL, manual_callback=True)
        )
        assert _redirect_uris(provider) == ["http://127.0.0.1:45678/callback"]
        assert provider._listener is None

    def test_manual_callback_keeps_registered_uri(self, monkeypatch):
        monkeypatch.setattr(mcp2cli, "_CallbackHTTPServer", _no_http_server)
        _seed(client_id="dcr-id", client=_registered_client())

        provider = self._prepare(
            _build(URL, manual_callback=True)
        )
        assert _redirect_uris(provider) == [REGISTERED_URI]

    def test_static_public_client_gets_final_redirect_uri(self):
        import anyio

        provider = self._prepare(
            _build(URL, client_id="pre-configured-id")
        )
        try:
            (uri,) = _redirect_uris(provider)
            client = anyio.run(provider.context.storage.get_client_info)
            assert client.client_id == "pre-configured-id"
            assert client.client_secret is None
            assert client.token_endpoint_auth_method == "none"
            assert [str(u) for u in client.redirect_uris] == [uri]
            assert provider.context.client_info == client
            assert _store().load() is None
        finally:
            provider._close_listener()

    def test_static_confidential_client_uses_client_secret_post(self):
        import anyio

        provider = self._prepare(
            _build(
                URL,
                client_id="slack-client-id",
                client_secret="slack-client-secret",
                flow="authorization_code",
                manual_callback=True,
            )
        )
        client = anyio.run(provider.context.storage.get_client_info)
        assert client.client_id == "slack-client-id"
        assert client.client_secret == "slack-client-secret"
        assert client.token_endpoint_auth_method == "client_secret_post"
        assert _store().load() is None


class TestRobustOAuthClientProvider:
    """Behaviour of the authorization-code provider subclass (issue #50)."""

    def test_initialize_restores_token_expiry(self):
        """A fresh process restoring tokens picks up the persisted expiry,
        so an expired access token correctly fails is_token_valid()."""
        _seed(tokens=_tokens(access_token="stale"), expires_at=time.time() - 60)
        provider = _build(URL)

        _initialize(provider)

        assert provider.context.token_expiry_time is not None
        assert provider.context.token_expiry_time < time.time()
        assert not provider.context.is_token_valid()

    def test_initialize_without_expiry_leaves_expiry_unset(self):
        """Tokens issued without expires_in are used as valid."""
        _seed(tokens=_tokens(expires_in=None), expires_at=None)
        provider = _build(URL)

        _initialize(provider)

        assert provider.context.current_tokens is not None
        assert provider.context.token_expiry_time is None

    def test_initialize_ignores_tokens_of_another_client(self):
        _seed(client_id="old", tokens=_tokens(), expires_at=time.time() + 600)
        provider = _build(URL, client_id="new")

        _initialize(provider)

        assert provider.context.current_tokens is None
        assert provider.context.token_expiry_time is None

    def test_refresh_failure_clears_client_info(self):
        """A definitive invalid_grant rejection clears the registered client
        so the subsequent re-auth performs fresh registration."""
        import anyio

        store = _seed(
            client_id="stale-dcr-id",
            client=_registered_client("stale-dcr-id"),
            tokens=_tokens(),
        )
        provider = _build(URL)
        response = _token_endpoint_response(400, b'{"error":"invalid_grant"}')

        async def _drive():
            await provider._initialize()
            assert provider.context.client_info is not None
            return await provider._handle_refresh_response(response)

        assert anyio.run(_drive) is False
        assert provider.context.client_info is None
        record = store.load()
        assert record.client is None
        assert record.tokens is None

    def test_transient_refresh_failure_preserves_cache(self):
        """Issue #59: a transient refresh failure (5xx, network blip) must
        NOT erase the stored client and tokens, otherwise the next headless
        run is forced into an interactive consent it can never complete."""
        import anyio

        store = _seed(
            client_id="dcr-id",
            client=_registered_client(),
            tokens=_tokens(),
            expires_at=time.time() - 60,
        )
        seeded = store.load()
        provider = _build(URL)
        response = _token_endpoint_response(503, b"<html>Service Unavailable</html>")

        async def _drive():
            await provider._initialize()
            return await provider._handle_refresh_response(response)

        assert anyio.run(_drive) is False
        assert provider.context.client_info is not None
        assert store.load() == seeded

    def test_unauthorized_refresh_failure_clears_cache(self):
        """A bare 401 from the token endpoint means client authentication
        failed (RFC 6749 §5.2) — definitive, so the record is wiped."""
        import anyio

        store = _seed(
            client_id="stale-dcr-id",
            client=_registered_client("stale-dcr-id"),
            tokens=_tokens(),
        )
        provider = _build(URL)
        response = _token_endpoint_response(401)

        async def _drive():
            await provider._initialize()
            return await provider._handle_refresh_response(response)

        assert anyio.run(_drive) is False
        assert provider.context.client_info is None
        assert store.load().client is None

    def test_refresh_preserves_refresh_token_when_omitted(self, monkeypatch):
        """Issue #58: a successful refresh whose response omits refresh_token
        must carry the previously stored refresh token forward (RFC 6749
        §5.1) and re-persist it, so subsequent refreshes still work."""
        import anyio

        store = _seed(
            client_id="dcr-id",
            client=_registered_client(),
            tokens=_tokens(access_token="old-access", refresh_token="keep-me"),
        )
        provider = _build(URL)
        saved = []
        save = provider.context.storage.store.save

        def capture(record):
            saved.append(record)
            save(record)

        monkeypatch.setattr(provider.context.storage.store, "save", capture)
        response = _token_endpoint_response(
            200,
            b'{"access_token":"new-access","token_type":"Bearer","expires_in":3600}',
        )

        async def _drive():
            await provider._initialize()
            return await provider._handle_refresh_response(response)

        assert anyio.run(_drive) is True
        assert provider.context.current_tokens.access_token == "new-access"
        assert provider.context.current_tokens.refresh_token == "keep-me"
        persisted = store.load()
        assert persisted.tokens.access_token == "new-access"
        assert persisted.tokens.refresh_token == "keep-me"
        assert persisted.client_id == "dcr-id"
        assert saved == [persisted]

    def test_new_grant_does_not_inherit_previous_refresh_token(self):
        import anyio

        store = _seed(client_id="dcr-id", client=_registered_client(), tokens=_tokens())
        provider = _build(URL)
        _initialize(provider)
        response = _token_endpoint_response(
            200, b'{"access_token":"new-access","token_type":"Bearer"}'
        )
        anyio.run(provider._handle_token_response, response)
        assert store.load().tokens.refresh_token is None

    def test_refresh_uses_new_refresh_token_when_present(self):
        """When the server DOES issue a new refresh token, it replaces the
        old one (the old token must be discarded per RFC 6749 §5.1)."""
        import anyio

        store = _seed(
            client_id="dcr-id",
            client=_registered_client(),
            tokens=_tokens(access_token="old-access", refresh_token="old-refresh"),
        )
        provider = _build(URL)
        response = _token_endpoint_response(
            200,
            b'{"access_token":"new-access","token_type":"Bearer",'
            b'"refresh_token":"new-refresh","expires_in":3600}',
        )

        async def _drive():
            await provider._initialize()
            return await provider._handle_refresh_response(response)

        assert anyio.run(_drive) is True
        assert provider.context.current_tokens.refresh_token == "new-refresh"
        assert store.load().tokens.refresh_token == "new-refresh"

    def test_plain_403_prepares_no_login(self):
        """A 403 that is not a scope step-up starts no login and binds nothing."""
        import anyio

        httpx = _sdk_httpx()
        provider = _build(URL)
        prepared = []

        async def _spy():
            prepared.append(True)

        provider._prepare_login = _spy

        async def _drive():
            request = httpx.Request("GET", URL)
            flow = provider.async_auth_flow(request)
            outbound = await flow.__anext__()
            while True:
                try:
                    outbound = await flow.asend(
                        httpx.Response(403, request=outbound)
                    )
                except StopAsyncIteration:
                    return

        anyio.run(_drive)
        assert prepared == []
        assert provider._listener is None


class TestPersistedDiscovery:
    _SPLIT_SERVER_URL = "https://gateway.example.com/netbox/mcp"
    _SPLIT_ISSUER = "https://sso.example.com/realms/mgmt"
    _SPLIT_TOKEN_ENDPOINT = (
        "https://sso.example.com/realms/mgmt/protocol/openid-connect/token"
    )

    def _split_origin_provider(self, port):
        """A provider for an MCP server whose authorization server lives on
        another origin (a gateway fronting a separate IdP)."""
        return _build(
            self._SPLIT_SERVER_URL,
            client_id="gateway-client",
            redirect_uri=f"http://localhost:{port}/callback",
            manual_callback=True,
        )

    def _seed_discovery(self, context):
        """What the SDK's 401 flow leaves in the context after discovery."""
        from mcp.shared.auth import OAuthMetadata, ProtectedResourceMetadata

        context.protected_resource_metadata = ProtectedResourceMetadata(
            resource=self._SPLIT_SERVER_URL,
            authorization_servers=[self._SPLIT_ISSUER],
        )
        context.auth_server_url = self._SPLIT_ISSUER
        context.oauth_metadata = OAuthMetadata(
            issuer=self._SPLIT_ISSUER,
            authorization_endpoint=f"{self._SPLIT_ISSUER}/protocol/openid-connect/auth",
            token_endpoint=self._SPLIT_TOKEN_ENDPOINT,
        )

    def test_refresh_after_restart_targets_discovered_token_endpoint(self):
        """A restarted process must refresh against the discovered
        authorization server, not ``<mcp-origin>/token``.

        Discovery only runs on a 401, while the refresh of an expired token
        happens before the first request is sent. Unless the discovered
        metadata survives the restart, the SDK falls back to the resource
        server's own origin; a gateway answers that with 404, the refresh
        fails and the user is sent to the browser although the refresh token
        is still valid."""
        import anyio

        token_body = (
            b'{"access_token":"a","token_type":"Bearer",'
            b'"refresh_token":"r","expires_in":300}'
        )

        first = self._split_origin_provider(19886)

        async def _login():
            await first._initialize()
            self._seed_discovery(first.context)
            await first._handle_token_response(
                _token_endpoint_response(200, token_body)
            )

        anyio.run(_login)
        # The access token has since expired.
        store = _store(self._SPLIT_SERVER_URL)
        store.save(store.load().model_copy(update={"expires_at": 1}))
        restarted = self._split_origin_provider(19886)
        requests = []

        def respond(request):
            requests.append(str(request.url))
            return _sdk_httpx().Response(200, json=_NEW_TOKENS, request=request)

        _run_flow(restarted, respond, url=self._SPLIT_SERVER_URL)
        assert requests == [self._SPLIT_TOKEN_ENDPOINT, self._SPLIT_SERVER_URL]
        assert store.load().discovery.auth_server_url == self._SPLIT_ISSUER

    def test_restart_restores_protected_resource_binding(self):
        """The restored discovery keeps the RFC 8707 resource and the issuer
        the client is bound to, so the refresh is scoped exactly like the
        original grant."""
        import anyio

        first = self._split_origin_provider(19887)

        async def _login():
            await first._initialize()
            self._seed_discovery(first.context)
            await first._handle_token_response(
                _token_endpoint_response(
                    200, b'{"access_token":"a","token_type":"Bearer"}'
                )
            )

        anyio.run(_login)
        restarted = self._split_origin_provider(19887)

        async def _check():
            await restarted._initialize()
            context = restarted.context
            assert context.auth_server_url == self._SPLIT_ISSUER
            assert context.should_include_resource_param(None)
            assert context.get_resource_url() == self._SPLIT_SERVER_URL

        anyio.run(_check)

    def test_no_grant_starts_without_discovery(self):
        """An empty store must not invent an issuer."""
        import anyio

        provider = self._split_origin_provider(19888)

        async def _check():
            await provider._initialize()
            assert provider.context.oauth_metadata is None
            assert provider.context.protected_resource_metadata is None
            assert provider.context.auth_server_url is None

        anyio.run(_check)

class TestRobustClientCredentialsProvider:
    """Behaviour of the client-credentials provider subclass (issue #57)."""

    def test_initialize_restores_token_expiry(self):
        """A fresh process using the client-credentials flow restores the
        persisted expiry, so an expired access token fails is_token_valid()
        and re-auth happens proactively instead of after a wasted 401."""
        _seed(
            client_id="my-id",
            tokens=_tokens(access_token="stale", refresh_token=None),
            expires_at=time.time() - 60,
        )
        provider = _build(
            URL, client_id="my-id", client_secret="my-secret"
        )

        _initialize(provider)

        assert provider.context.current_tokens.access_token == "stale"
        assert provider.context.token_expiry_time is not None
        assert provider.context.token_expiry_time < time.time()
        assert not provider.context.is_token_valid()

    def test_tokens_saved_without_the_secret(self):
        import anyio

        provider = _build(
            URL, client_id="my-id", client_secret="my-secret"
        )
        anyio.run(provider.context.storage.set_tokens, _tokens(refresh_token=None))

        store = _store()
        assert "my-secret" not in store.record_path.read_text()
        assert store.load().client_id == "my-id"
        assert store.load().client is None


class TestBuildOAuthProvider:
    """Tests for build_oauth_provider factory."""

    def test_client_credentials_returns_provider(self):
        provider = _build(
            URL,
            client_id="my-id",
            client_secret="my-secret",
            scope="read write",
        )
        from mcp.client.auth.extensions.client_credentials import ClientCredentialsOAuthProvider

        assert isinstance(provider, ClientCredentialsOAuthProvider)
        assert isinstance(provider.context.storage, mcp2cli.RecordTokenStorage)

    def test_auth_code_returns_provider(self):
        provider = _build(URL, scope="read")
        from mcp.client.auth.oauth2 import OAuthClientProvider

        assert isinstance(provider, OAuthClientProvider)
        assert isinstance(provider.context.storage, mcp2cli.RecordTokenStorage)

    def test_auth_code_uses_custom_redirect_uri(self):
        """When redirect_uri is given the provider uses it verbatim."""
        from mcp.client.auth.oauth2 import OAuthClientProvider

        custom_uri = "http://localhost:19876/oauth/callback"
        provider = _build(URL, redirect_uri=custom_uri)
        assert isinstance(provider, OAuthClientProvider)
        assert _redirect_uris(provider) == [custom_uri]

    def test_redirect_uri_https_rejected(self):
        with pytest.raises(SystemExit):
            _build(URL, redirect_uri="https://localhost:3334/callback")

    def test_redirect_uri_no_port_rejected(self):
        with pytest.raises(SystemExit):
            _build(URL, redirect_uri="http://localhost/callback")

    def test_redirect_uri_non_loopback_rejected(self):
        with pytest.raises(SystemExit):
            _build(URL, redirect_uri="http://example.com:3334/callback")

    def test_redirect_uri_ipv6_loopback_accepted(self):
        """::1 (IPv6 loopback) should be accepted as a valid redirect host."""
        from mcp.client.auth.oauth2 import OAuthClientProvider

        provider = _build(URL, redirect_uri="http://[::1]:19878/callback")
        assert isinstance(provider, OAuthClientProvider)

    def test_placeholder_redirect_when_nothing_registered(self):
        """The real port is chosen only when a login starts."""
        provider = _build(URL)
        assert _redirect_uris(provider) == ["http://127.0.0.1/callback"]

    def test_registered_redirect_used_at_build(self):
        """Issue #54: the registered redirect URI, port included, is kept."""
        _seed(client_id="dcr-id", client=_registered_client())
        provider = _build(URL)
        assert _redirect_uris(provider) == [REGISTERED_URI]

    def test_explicit_redirect_uri_not_affected_by_registered(self):
        _seed(client_id="dcr-id", client=_registered_client())
        provider = _build(
            URL, redirect_uri="http://localhost:19890/callback"
        )
        assert _redirect_uris(provider) == ["http://localhost:19890/callback"]

    def test_client_id_only_is_a_static_public_client(self):
        """client_id without client_secret skips DCR, and is never written."""
        import anyio

        provider = _build(
            URL,
            client_id="pre-configured-id",
            redirect_uri="http://localhost:19877/oauth/callback",
        )
        client = anyio.run(provider.context.storage.get_client_info)
        assert client.client_id == "pre-configured-id"
        assert client.client_secret is None
        assert client.token_endpoint_auth_method == "none"
        assert [str(u) for u in client.redirect_uris] == ["http://localhost:19877/oauth/callback"]
        assert _store().load() is None

    def test_flow_authorization_code_with_secret_returns_auth_code_provider(self):
        """flow='authorization_code' with both client_id and client_secret
        must return OAuthClientProvider (not ClientCredentialsOAuthProvider)."""
        from mcp.client.auth.oauth2 import OAuthClientProvider
        from mcp.client.auth.extensions.client_credentials import ClientCredentialsOAuthProvider

        provider = _build(
            URL,
            client_id="my-id",
            client_secret="my-secret",
            scope="read write",
            redirect_uri="http://localhost:19879/callback",
            flow="authorization_code",
        )
        assert isinstance(provider, OAuthClientProvider)
        assert not isinstance(provider, ClientCredentialsOAuthProvider)

    def test_flow_authorization_code_confidential_client(self):
        """flow='authorization_code' with client_secret uses client_secret_post,
        and the secret stays in memory."""
        import anyio

        provider = _build(
            URL,
            client_id="slack-client-id",
            client_secret="slack-client-secret",
            redirect_uri="http://localhost:19880/callback",
            flow="authorization_code",
        )
        client = anyio.run(provider.context.storage.get_client_info)
        assert client.client_id == "slack-client-id"
        assert client.client_secret == "slack-client-secret"
        assert client.token_endpoint_auth_method == "client_secret_post"
        assert _store().load() is None

    def test_flow_auto_with_id_and_secret_returns_client_credentials(self):
        """flow='auto' (default) with both id+secret → client credentials."""
        from mcp.client.auth.extensions.client_credentials import ClientCredentialsOAuthProvider

        provider = _build(
            URL, client_id="my-id", client_secret="my-secret", flow="auto"
        )
        assert isinstance(provider, ClientCredentialsOAuthProvider)

    def test_flow_client_credentials_explicit(self):
        """flow='client_credentials' explicit returns client credentials provider."""
        from mcp.client.auth.extensions.client_credentials import ClientCredentialsOAuthProvider

        provider = _build(
            URL, client_id="my-id", client_secret="my-secret", flow="client_credentials"
        )
        assert isinstance(provider, ClientCredentialsOAuthProvider)

    def test_find_free_port(self):
        port = mcp2cli._find_free_port()
        assert isinstance(port, int)
        assert 1024 <= port <= 65535


def _http_provider(url, expired):
    _seed(
        url,
        client_id="test-client",
        client=_registered_client("test-client"),
        tokens=_tokens(access_token="old-token", refresh_token="refresh-token"),
        expires_at=1 if expired else time.time() + 3600,
    )
    return _build(url, manual_callback=True)


@pytest.mark.parametrize("expired", [False, True])
@pytest.mark.parametrize("operation", ["openapi-schema", "graphql-schema", "openapi-call", "graphql-call"])
def test_oauth_http_requests_use_sdk_auth(
    operation, expired, monkeypatch, capsys, petstore_spec, graphql_schema,
):
    import argparse
    from mcp.shared import _httpx_utils

    sdk_httpx = _sdk_httpx()
    url = "https://example.com/api"
    provider = _http_provider(url, expired)
    calls = []

    def respond(request):
        calls.append(request)
        if request.url.path == "/token":
            assert b"grant_type=refresh_token" in request.content
            assert b"refresh_token=refresh-token" in request.content
            return sdk_httpx.Response(200, json={
                "access_token": "new-token", "token_type": "Bearer", "expires_in": 3600,
            })
        expected_token = "new-token" if expired else "old-token"
        assert request.headers["Authorization"] == f"Bearer {expected_token}"
        if operation == "openapi-schema":
            return sdk_httpx.Response(200, json=petstore_spec)
        if operation == "graphql-schema":
            assert "__schema" in json.loads(request.content)["query"]
            return sdk_httpx.Response(200, json={"data": {"__schema": graphql_schema}})
        if operation == "openapi-call":
            assert request.url.params["tag"] == "a b"
            return sdk_httpx.Response(200, json={"ok": True})
        assert "status" in json.loads(request.content)["query"]
        return sdk_httpx.Response(200, json={"data": {"status": "ready"}})

    monkeypatch.setattr(
        _httpx_utils, "create_mcp_http_client",
        lambda **kwargs: sdk_httpx.AsyncClient(
            transport=sdk_httpx.MockTransport(respond), **kwargs,
        ),
    )
    if operation == "openapi-schema":
        assert mcp2cli.load_openapi_spec(url, [], None, 0, True, provider)["paths"]
    elif operation == "graphql-schema":
        assert mcp2cli.load_graphql_schema(url, [], None, 0, True, provider) == graphql_schema
    elif operation == "openapi-call":
        cmd = mcp2cli.CommandDef(name="status", method="get", path="/api", params=[
            mcp2cli.ParamDef("tag", "tag", str, location="query"),
        ])
        args = argparse.Namespace(tag="a b")
        mcp2cli.execute_openapi(args, cmd, "https://example.com", [], False, False,
                               oauth_provider=provider, json_output=True)
        assert json.loads(capsys.readouterr().out) == {"ok": True}
    else:
        cmd = mcp2cli.CommandDef(
            name="status", graphql_operation_type="query", graphql_field_name="status",
            graphql_return_type={"kind": "SCALAR", "name": "String"},
        )
        mcp2cli.execute_graphql(argparse.Namespace(), cmd, url, graphql_schema,
                               [], False, False, oauth_provider=provider, json_output=True)
        assert json.loads(capsys.readouterr().out) == "ready"
    assert len(calls) == (2 if expired else 1)
    assert str(calls[-1].url).startswith(url)
    if expired:
        assert _store(url).load().tokens.access_token == "new-token"


@pytest.mark.parametrize("status", [302, 403, 500])
def test_sdk_http_errors_remain_readable(status, capsys):
    response = _sdk_httpx().Response(status, text="request rejected")
    with pytest.raises(SystemExit) as excinfo:
        mcp2cli._handle_http_error(response)
    assert excinfo.value.code == 1
    assert f"Error {status}: request rejected" in capsys.readouterr().err


@pytest.mark.parametrize("expired", [False, True])
def test_oauth_multipart_upload(expired, tmp_path, monkeypatch, capsys):
    import argparse
    from email.parser import BytesParser
    from email.policy import default
    from mcp.shared import _httpx_utils

    sdk_httpx = _sdk_httpx()
    url = "https://example.com/upload"
    provider = _http_provider(url, expired)
    contents = bytes(range(256)) * 513
    upload = tmp_path / "payload.bin"
    upload.write_bytes(contents)
    handles = []
    collect = mcp2cli._collect_openapi_params

    def collect_with_handles(*args):
        result = collect(*args)
        handles.extend(part[1] for part in result[4].values())
        return result

    monkeypatch.setattr(mcp2cli, "_collect_openapi_params", collect_with_handles)
    paths = []

    class UploadTransport(sdk_httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            body = await request.aread()
            paths.append(request.url.path)
            if request.url.path == "/token":
                assert b"grant_type=refresh_token" in body
                assert b"refresh_token=refresh-token" in body
                return sdk_httpx.Response(200, json={
                    "access_token": "new-token", "token_type": "Bearer", "expires_in": 3600,
                })
            assert request.url.path == "/upload"
            token = "new-token" if expired else "old-token"
            assert request.headers["Authorization"] == f"Bearer {token}"
            assert set(request.extensions["timeout"].values()) == {60}
            message = BytesParser(policy=default).parsebytes(
                f"Content-Type: {request.headers['Content-Type']}\r\n\r\n".encode() + body,
            )
            assert message.get_content_type() == "multipart/form-data"
            boundary = message.get_boundary().encode()
            assert body.startswith(b"--" + boundary + b"\r\n")
            assert body.endswith(b"--" + boundary + b"--\r\n")
            parts = {part.get_param("name", header="content-disposition"): part
                     for part in message.iter_parts()}
            assert parts["file"].get_filename() == "payload.bin"
            assert parts["file"].get_payload(decode=True) == contents
            assert parts["caption"].get_payload(decode=True) == "测试 café".encode("utf-8")
            assert all(not handle.closed for handle in handles)
            return sdk_httpx.Response(200, json={"uploaded": True})

    monkeypatch.setattr(
        _httpx_utils, "create_mcp_http_client",
        lambda **kwargs: sdk_httpx.AsyncClient(transport=UploadTransport(), **kwargs),
    )
    cmd = mcp2cli.CommandDef(
        name="upload", method="post", path="/upload", content_type="multipart/form-data",
        params=[mcp2cli.ParamDef("file", "file", str, location="file"),
                mcp2cli.ParamDef("caption", "caption", str)],
    )
    mcp2cli.execute_openapi(
        argparse.Namespace(file=str(upload), caption="测试 café"), cmd,
        "https://example.com", [], False, False, oauth_provider=provider, json_output=True,
    )
    assert json.loads(capsys.readouterr().out) == {"uploaded": True}
    assert paths == (["/token", "/upload"] if expired else ["/upload"])
    assert len(handles) == 1 and handles[0].closed
    if expired:
        assert _store(url).load().tokens.access_token == "new-token"


def test_oauth_multipart_upload_over_http(tmp_path, monkeypatch, capsys):
    import argparse
    import threading
    from email.parser import BytesParser
    from email.policy import default
    from http.server import BaseHTTPRequestHandler, HTTPServer

    sdk_httpx = _sdk_httpx()
    received = []

    class TokenAuth(sdk_httpx.Auth):
        async def async_auth_flow(self, request):
            request.headers["Authorization"] = "Bearer loopback-token"
            yield request

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append((self.headers, body))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"uploaded": true}')

    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    contents = bytes(range(256)) * 513
    upload = tmp_path / "network.bin"
    upload.write_bytes(contents)
    cmd = mcp2cli.CommandDef(
        name="upload", method="post", path="/upload", content_type="multipart/form-data",
        params=[mcp2cli.ParamDef("file", "file", str, location="file"),
                mcp2cli.ParamDef("caption", "caption", str)],
    )
    try:
        mcp2cli.execute_openapi(
            argparse.Namespace(file=str(upload), caption="loopback"), cmd,
            f"http://127.0.0.1:{server.server_port}", [], False, False,
            oauth_provider=TokenAuth(), json_output=True,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert json.loads(capsys.readouterr().out) == {"uploaded": True}
    assert len(received) == 1
    headers, body = received[0]
    assert headers["Authorization"] == "Bearer loopback-token"
    message = BytesParser(policy=default).parsebytes(
        f"Content-Type: {headers['Content-Type']}\r\n\r\n".encode() + body,
    )
    parts = {part.get_param("name", header="content-disposition"): part
             for part in message.iter_parts()}
    assert parts["file"].get_filename() == "network.bin"
    assert parts["file"].get_payload(decode=True) == contents
    assert parts["caption"].get_payload(decode=True) == b"loopback"


@pytest.mark.parametrize("timeout", [30, 60])
def test_oauth_request_preserves_redirect_response(timeout, monkeypatch):
    from mcp.shared import _httpx_utils

    sdk_httpx = _sdk_httpx()
    calls = []

    class TokenAuth(sdk_httpx.Auth):
        async def async_auth_flow(self, request):
            request.headers["Authorization"] = "Bearer test-token"
            yield request

    async def respond(request):
        await request.aread()
        calls.append(request)
        return sdk_httpx.Response(302, headers={"Location": "https://other.example/target"})

    monkeypatch.setattr(
        _httpx_utils, "create_mcp_http_client",
        lambda **kwargs: sdk_httpx.AsyncClient(
            transport=sdk_httpx.MockTransport(respond), follow_redirects=True, **kwargs,
        ),
    )
    response = mcp2cli._http_request(
        "GET", "https://example.com/start", timeout=timeout, oauth_provider=TokenAuth(),
    )
    assert response.status_code == 302
    assert len(calls) == 1
    assert str(calls[0].url) == "https://example.com/start"
    assert calls[0].headers["Authorization"] == "Bearer test-token"
    assert set(calls[0].extensions["timeout"].values()) == {timeout}


class TestOAuthCLIValidation:
    """Tests for OAuth CLI argument validation."""

    def _run(self, *args) -> subprocess.CompletedProcess:
        cmd = [sys.executable, "-m", "mcp2cli", *args]
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=10)

    def test_client_id_without_secret_accepted(self, mcp_http_server):
        """--oauth-client-id alone is valid (pre-configured client, no DCR)."""
        r = self._run("--mcp", mcp_http_server, "--oauth-client-id", "my-id", "--list")
        assert r.returncode == 0, r.stderr
        assert "--oauth-client-secret" not in r.stderr

    def test_client_secret_without_id_errors(self):
        r = self._run("--mcp", "https://example.com/mcp", "--oauth-client-secret", "secret", "--list")
        assert r.returncode != 0
        assert "--oauth-client-id" in r.stderr

    def test_oauth_with_stdio_errors(self):
        r = self._run("--mcp-stdio", "echo test", "--oauth", "--list")
        assert r.returncode != 0
        assert "not supported with --mcp-stdio" in r.stderr

    def test_oauth_with_spec_accepted(self, petstore_server):
        r = self._run("--spec", f"{petstore_server}/openapi.json", "--oauth", "--list")
        assert r.returncode == 0, r.stderr

    def test_oauth_with_graphql_accepted(self, graphql_server):
        r = self._run("--graphql", graphql_server, "--oauth", "--list")
        assert r.returncode == 0, r.stderr

    def test_oauth_with_local_spec_needs_base_url(self):
        """--oauth with a local spec file requires --base-url for OAuth discovery."""
        r = self._run("--spec", "./local.json", "--oauth", "--list")
        assert r.returncode != 0
        assert "--base-url" in r.stderr

    def test_oauth_flags_in_help(self):
        r = self._run("--help")
        assert "--oauth" in r.stdout
        assert "--oauth-client-id" in r.stdout
        assert "--oauth-client-secret" in r.stdout
        assert "--oauth-scope" in r.stdout
        assert "--oauth-redirect-uri" in r.stdout
        assert "--oauth-flow" in r.stdout
        assert "--oauth-manual-callback" in r.stdout

    def test_env_secret_in_client_id(self, mcp_http_server):
        """--oauth-client-id env:VAR should resolve from environment."""
        env = {**os.environ, "MCP2CLI_TEST_ID": "resolved-id"}
        cmd = [
            sys.executable, "-m", "mcp2cli",
            "--mcp", mcp_http_server,
            "--oauth-client-id", "env:MCP2CLI_TEST_ID",
            "--oauth-client-secret", "literal-secret",
            "--list",
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=10, env=env)
        assert r.returncode == 0, r.stderr
        assert "environment variable" not in r.stderr

    def test_env_secret_missing_var_errors(self):
        r = self._run(
            "--mcp", "https://example.com/mcp",
            "--oauth-client-id", "env:NONEXISTENT_VAR_99999",
            "--oauth-client-secret", "secret",
            "--list",
        )
        assert r.returncode != 0
        assert "NONEXISTENT_VAR_99999" in r.stderr


class TestCallbackHandler:
    def test_parallel_listeners_keep_separate_results(self):
        import threading

        with (
            mcp2cli._CallbackHTTPServer("127.0.0.1", 0) as first,
            mcp2cli._CallbackHTTPServer("127.0.0.1", 0) as second,
        ):
            for server, query in (
                (first, "code=test-code&state=test-state"),
                (second, "error=access_denied"),
            ):
                thread = threading.Thread(target=server.handle_request, daemon=True)
                thread.start()
                url = f"http://127.0.0.1:{server.server_port}/callback?{query}"
                with _LOOPBACK_BROWSER.open(url, timeout=5) as response:
                    assert response.status == 200
                thread.join(timeout=5)
                assert server.done.is_set()
            assert first.auth_code == "test-code"
            assert first.state == "test-state"
            assert first.error is None
            assert second.error == "access_denied"
            assert second.auth_code is None


class TestLocalListenerCallbackResult:
    """The default flow's callback_handler, driven by a real redirect request.

    ``_prepare_login`` binds the loopback listener; the handler serves one
    request and turns it into whatever the installed SDK expects. These tests
    issue the redirect over HTTP the way a browser would, so the whole path --
    handler, listener state, result construction -- is exercised.
    """

    @staticmethod
    def _drive(provider, query):
        """GET ``query`` against the provider's listener; return its result."""
        import threading

        import anyio

        anyio.run(provider._prepare_login)
        redirect_uri = str(provider.context.client_metadata.redirect_uris[0])
        # The socket is already listening (HTTPServer binds in its
        # constructor), so this request queues until handle_request accepts it.
        redirect = threading.Thread(
            target=lambda: _LOOPBACK_BROWSER.open(f"{redirect_uri}?{query}", timeout=5).read(),
            daemon=True,
        )
        redirect.start()
        try:
            return anyio.run(provider.context.callback_handler)
        finally:
            redirect.join(timeout=5)

    def test_each_login_binds_its_own_listener(self):
        provider = _build(URL)
        for code in ("first", "second"):
            result = self._drive(provider, f"code={code}&state=state")
            assert _code_state(result) == (code, "state")
            assert provider._listener is None

    @pytest.mark.skipif(not _ipv6_loopback_available(), reason="no IPv6 loopback")
    def test_ipv6_redirect_uri_login(self):
        with _listening_socket("::1") as probe:
            uri = f"http://[::1]:{probe}/callback"
        provider = _build(URL, redirect_uri=uri)
        result = self._drive(provider, "code=v6&state=s6")
        assert _code_state(result) == ("v6", "s6")
        assert _port_bindable("::1", probe)

    def test_redirect_with_iss_is_forwarded(self):
        """RFC 9207: an issuer that reaches the listener must reach the SDK, or
        the flow dies with 'Authorization response missing iss parameter'."""
        provider = _build(URL)

        result = self._drive(
            provider,
            "code=live-code&state=live-state&iss=https%3A%2F%2Fissuer.example.com",
        )

        assert _code_state(result) == ("live-code", "live-state")
        if _SDK_CARRIES_ISS:
            assert result.iss == "https://issuer.example.com"

    def test_redirect_without_iss_stays_absent(self):
        """Servers that omit iss must not be handed an empty one: the SDK only
        rejects a missing issuer when the metadata advertised it."""
        provider = _build(URL)

        result = self._drive(provider, "code=plain-code&state=plain-state")

        assert _code_state(result) == ("plain-code", "plain-state")
        if _SDK_CARRIES_ISS:
            assert result.iss is None


class TestParseOAuthCallbackInput:
    """Tests for parsing a pasted OAuth callback URL (issue #71)."""

    def test_full_url(self):
        code, state, iss = mcp2cli._parse_oauth_callback_input(
            "http://127.0.0.1:5311/callback?code=abc123&state=xyz789"
        )
        assert (code, state, iss) == ("abc123", "xyz789", None)

    def test_query_string_only(self):
        """A user who copied only the query part still gets through."""
        assert mcp2cli._parse_oauth_callback_input("code=abc&state=xyz") == (
            "abc",
            "xyz",
            None,
        )

    def test_strips_surrounding_whitespace_and_quotes(self):
        code, state, _ = mcp2cli._parse_oauth_callback_input(
            '  "http://127.0.0.1:1/callback?code=a&state=b"\n'
        )
        assert (code, state) == ("a", "b")

    def test_percent_encoded_code_is_decoded(self):
        code, _, _ = mcp2cli._parse_oauth_callback_input(
            "http://127.0.0.1:1/callback?code=a%2Fb%3Dc&state=s"
        )
        assert code == "a/b=c"

    def test_iss_is_extracted_and_decoded(self):
        """RFC 9207: the SDK validates iss when the server advertises it, so a
        dropped iss fails the flow with 'Authorization response missing iss'."""
        code, state, iss = mcp2cli._parse_oauth_callback_input(
            "http://127.0.0.1:1/callback?code=a&state=b"
            "&iss=https%3A%2F%2Fclerk.example.com"
        )
        assert (code, state, iss) == ("a", "b", "https://clerk.example.com")

    def test_empty_iss_is_reported_as_absent(self):
        """An empty ``iss=`` must reach the SDK as ``None``: absent is accepted
        unless the server advertised the parameter, whereas ``""`` would be
        rejected as an issuer mismatch."""
        assert mcp2cli._parse_oauth_callback_input(
            "http://127.0.0.1:1/callback?code=a&state=b&iss="
        ) == ("a", "b", None)

    def test_error_redirect_raises_with_description(self):
        with pytest.raises(RuntimeError, match=r"access_denied \(user said no\)"):
            mcp2cli._parse_oauth_callback_input(
                "http://127.0.0.1:1/callback?error=access_denied"
                "&error_description=user+said+no"
            )

    def test_missing_code_rejected(self):
        with pytest.raises(ValueError, match="no 'code' parameter"):
            mcp2cli._parse_oauth_callback_input("http://127.0.0.1:1/callback?state=xyz")

    def test_missing_state_rejected(self):
        """The SDK compares state with compare_digest and treats None as a
        mismatch, so demand it here instead of emitting its opaque error."""
        with pytest.raises(ValueError, match="no 'state' parameter"):
            mcp2cli._parse_oauth_callback_input("http://127.0.0.1:1/callback?code=abc")

    def test_empty_input_rejected(self):
        with pytest.raises(ValueError, match="No callback URL"):
            mcp2cli._parse_oauth_callback_input("   \n")


class TestPromptOAuthCallback:
    """Tests for reading the callback URL from stdin (issue #71)."""

    def test_reads_url_from_stdin(self, monkeypatch, capsys):
        monkeypatch.setattr(
            sys, "stdin", io.StringIO("http://127.0.0.1:1/callback?code=c1&state=s1\n")
        )
        assert mcp2cli._prompt_oauth_callback() == ("c1", "s1", None)
        assert "Paste the full callback URL" in capsys.readouterr().err

    def test_reprompts_after_malformed_paste(self, monkeypatch, capsys):
        """A typo must not burn the still-valid authorization code."""
        monkeypatch.setattr(
            sys,
            "stdin",
            io.StringIO("not-a-url\nhttp://127.0.0.1:1/callback?code=c2&state=s2\n"),
        )
        assert mcp2cli._prompt_oauth_callback() == ("c2", "s2", None)
        assert "attempt(s) left" in capsys.readouterr().err

    def test_gives_up_after_exhausting_attempts(self, monkeypatch):
        monkeypatch.setattr(sys, "stdin", io.StringIO("junk\njunk\njunk\nignored\n"))
        with pytest.raises(ValueError):
            mcp2cli._prompt_oauth_callback(attempts=3)

    def test_eof_raises_runtime_error(self, monkeypatch):
        monkeypatch.setattr(sys, "stdin", io.StringIO(""))
        with pytest.raises(RuntimeError, match="stdin closed"):
            mcp2cli._prompt_oauth_callback()

    def test_server_side_error_is_not_reprompted(self, monkeypatch):
        """An error= redirect is terminal: re-asking the user cannot help."""
        monkeypatch.setattr(
            sys,
            "stdin",
            io.StringIO("http://127.0.0.1:1/callback?error=access_denied\n"),
        )
        with pytest.raises(RuntimeError, match="access_denied"):
            mcp2cli._prompt_oauth_callback()


class TestManualCallbackProvider:
    """--oauth-manual-callback binds no local listener (issue #71)."""

    def test_manual_callback_binds_no_local_server(self, monkeypatch):
        import anyio

        monkeypatch.setattr(mcp2cli, "_CallbackHTTPServer", _no_http_server)
        from mcp.client.auth.oauth2 import OAuthClientProvider

        provider = _build(URL, manual_callback=True)
        assert isinstance(provider, OAuthClientProvider)
        anyio.run(provider._prepare_login)

    def test_default_flow_binds_a_server_only_when_login_starts(self, monkeypatch):
        import anyio

        original = mcp2cli._CallbackHTTPServer
        servers = []

        def _spy(host, port):
            server = original(host, port)
            servers.append(server)
            return server

        monkeypatch.setattr(mcp2cli, "_CallbackHTTPServer", _spy)
        try:
            provider = _build(URL)
            assert servers == []
            anyio.run(provider._prepare_login)
            assert len(servers) == 1
        finally:
            for server in servers:
                server.server_close()

    def test_manual_callback_handler_reads_stdin(self, monkeypatch):
        import anyio

        provider = _build(URL, manual_callback=True)
        monkeypatch.setattr(
            sys, "stdin", io.StringIO("http://127.0.0.1:1/callback?code=zz&state=yy\n")
        )
        assert _code_state(anyio.run(provider.context.callback_handler)) == ("zz", "yy")

    def test_manual_callback_handler_forwards_iss(self, monkeypatch):
        """Servers that send iss (RFC 9207) fail the token exchange unless the
        handler forwards it to the SDK."""
        import anyio

        provider = _build(URL, manual_callback=True)
        monkeypatch.setattr(
            sys,
            "stdin",
            io.StringIO(
                "http://127.0.0.1:1/callback?code=zz&state=yy"
                "&iss=https%3A%2F%2Fissuer.example.com\n"
            ),
        )
        result = anyio.run(provider.context.callback_handler)

        assert _code_state(result) == ("zz", "yy")
        if _SDK_CARRIES_ISS:
            assert result.iss == "https://issuer.example.com"

    def test_manual_redirect_handler_prints_url_and_skips_browser(
        self, monkeypatch, capsys
    ):
        import anyio

        opened = []
        monkeypatch.setattr(mcp2cli.webbrowser, "open", opened.append)
        provider = _build(URL, manual_callback=True)
        auth_url = "https://auth.example.com/authorize?client_id=x"
        anyio.run(provider.context.redirect_handler, auth_url)
        err = capsys.readouterr().err
        assert auth_url in err
        assert opened == [], "must not try to open a browser on a headless host"

    def test_baked_config_round_trips_flag(self):
        argv = mcp2cli._baked_to_argv(
            {
                "source_type": "mcp",
                "source": "https://example.com/mcp",
                "oauth": True,
                "oauth_manual_callback": True,
            }
        )
        assert "--oauth-manual-callback" in argv

    def test_baked_config_omits_flag_when_unset(self):
        argv = mcp2cli._baked_to_argv(
            {
                "source_type": "mcp",
                "source": "https://example.com/mcp",
                "oauth": True,
            }
        )
        assert "--oauth-manual-callback" not in argv


def _fake_authorization_server(token_forms, registered_redirects):
    """An httpx responder playing MCP server + authorization server (with DCR).

    Every token-endpoint form is appended to ``token_forms``.
    """
    httpx = _sdk_httpx()

    def respond(request):
        path = request.url.path
        if path == "/mcp" and "authorization" not in request.headers:
            return httpx.Response(
                401,
                headers={
                    "WWW-Authenticate": "Bearer resource_metadata="
                    '"https://as.example.com/.well-known/oauth-protected-resource"'
                },
                request=request,
            )
        if path == "/.well-known/oauth-protected-resource":
            payload = {
                "resource": "https://as.example.com/mcp",
                "authorization_servers": ["https://as.example.com"],
            }
        elif "oauth-authorization-server" in path or path.endswith(
            "openid-configuration"
        ):
            payload = {
                "issuer": "https://as.example.com",
                "authorization_endpoint": "https://as.example.com/authorize",
                "token_endpoint": "https://as.example.com/realm/token",
                "registration_endpoint": "https://as.example.com/register",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
            }
        elif path == "/register":
            body = json.loads(request.content)
            registered_redirects.append(body["redirect_uris"])
            return httpx.Response(
                201,
                json={
                    "client_id": "dcr-client",
                    "redirect_uris": body["redirect_uris"],
                    "grant_types": body.get(
                        "grant_types", ["authorization_code", "refresh_token"]
                    ),
                },
                request=request,
            )
        elif path == "/realm/token":
            form = httpx.QueryParams(request.content.decode())
            token_forms.append(form)
            payload = {
                "access_token": "TOKEN-OK",
                "refresh_token": "TOKEN-RT",
                "token_type": "Bearer",
                "expires_in": 3600,
            }
        else:
            payload = {"ok": True}
        return httpx.Response(200, json=payload, request=request)

    return respond


class TestManualCallbackEndToEnd:
    """The pasted URL must actually complete the PKCE exchange (issue #71)."""

    def test_pasted_callback_completes_token_exchange(self, monkeypatch):
        httpx = _sdk_httpx()
        # The redirect URI is settled at the 401, before registration.
        monkeypatch.setattr(mcp2cli, "_find_free_port", lambda: 45679)

        provider = _build(
            "https://as.example.com/mcp", manual_callback=True, interactive=True
        )

        # Stand in for the browser on the user's laptop: take the URL mcp2cli
        # printed, then type back exactly what that browser's address bar
        # would show. State comes from the real auth URL, so the SDK's
        # compare_digest check is genuinely exercised.
        original_redirect = provider.context.redirect_handler

        async def redirect_handler(url):
            await original_redirect(url)
            state = httpx.URL(url).params["state"]
            monkeypatch.setattr(
                sys,
                "stdin",
                io.StringIO(f"http://127.0.0.1:9/callback?code=THE-CODE&state={state}\n"),
            )

        provider.context.redirect_handler = redirect_handler

        token_forms = []
        registered_redirects = []
        respond = _fake_authorization_server(token_forms, registered_redirects)
        final = _run_flow(provider, respond)[-1]

        assert len(token_forms) == 1, "expected exactly one token exchange"
        assert token_forms[0].get("code") == "THE-CODE"
        assert token_forms[0].get("code_verifier"), "PKCE verifier must be sent"
        assert final.headers.get("authorization") == "Bearer TOKEN-OK"
        callback = "http://127.0.0.1:45679/callback"
        assert registered_redirects == [[callback]]
        assert token_forms[0].get("redirect_uri") == callback
        record = _store("https://as.example.com/mcp").load()
        assert record.client.client_id == "dcr-client"
        assert record.client_id == "dcr-client"
        assert record.tokens.access_token == "TOKEN-OK"
        assert record.expires_at is not None
        store = _store(AS_URL)
        store.save(record.model_copy(update={"expires_at": time.time() - 1}))
        _run_flow(_build(AS_URL), respond)
        assert token_forms[-1]["grant_type"] == "refresh_token"


# ---------------------------------------------------------------------------
# Locked auth flow
# ---------------------------------------------------------------------------

AS_URL = "https://as.example.com/mcp"
HOLDER = Path(__file__).parent / "_auth_lock_holder.py"
_PRM_URL = "https://as.example.com/.well-known/oauth-protected-resource"
_AS_METADATA = {
    "issuer": "https://as.example.com",
    "authorization_endpoint": "https://as.example.com/authorize",
    "token_endpoint": "https://as.example.com/token",
    "registration_endpoint": "https://as.example.com/register",
    "response_types_supported": ["code"],
    "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
    "code_challenge_methods_supported": ["S256"],
}
_NEW_TOKENS = {
    "access_token": "NEW-AT",
    "token_type": "Bearer",
    "refresh_token": "NEW-RT",
    "expires_in": 3600,
}

needs_posix_permissions = pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="needs POSIX non-root permissions"
)


def _kind(request) -> str:
    path = request.url.path
    if path == "/mcp":
        return "resource"
    if path in ("/token", "/register", "/authorize"):
        return path[1:]
    return "metadata"


class _Server:
    """Answers every request an auth flow yields and records what it saw.

    ``seen`` holds ``(kind, Authorization header)`` as it was when the
    request was yielded: the flow mutates the resource request's headers.
    """

    def __init__(self, resource=(200,), token=(200, _NEW_TOKENS), on_resource=None):
        self.resource = list(resource)
        self.token = token
        self.on_resource = on_resource
        self.seen = []

    @property
    def kinds(self):
        return [kind for kind, _ in self.seen]

    def __call__(self, request):
        httpx = _sdk_httpx()
        kind = _kind(request)
        self.seen.append((kind, request.headers.get("authorization")))
        if kind == "resource":
            if self.on_resource is not None:
                self.on_resource(request)
            status = self.resource.pop(0) if len(self.resource) > 1 else self.resource[0]
            headers = (
                {"WWW-Authenticate": f'Bearer resource_metadata="{_PRM_URL}"'}
                if status == 401
                else {}
            )
            return httpx.Response(status, json={}, headers=headers, request=request)
        if kind == "token":
            status, payload = self.token
            return httpx.Response(status, json=payload, request=request)
        if kind == "register":
            body = json.loads(request.content)
            return httpx.Response(
                201,
                json={
                    "client_id": "dcr-id",
                    "redirect_uris": body["redirect_uris"],
                    "grant_types": body.get("grant_types"),
                    "token_endpoint_auth_method": "none",
                },
                request=request,
            )
        if request.url.path == "/.well-known/oauth-protected-resource":
            payload = {"resource": AS_URL, "authorization_servers": ["https://as.example.com"]}
            return httpx.Response(200, json=payload, request=request)
        if "oauth-authorization-server" in request.url.path:
            return httpx.Response(200, json=_AS_METADATA, request=request)
        return httpx.Response(404, request=request)


async def drive(provider, request, responder) -> list:
    """Drive ``provider.async_auth_flow(request)``; return what it yielded."""
    import anyio

    yielded = []
    flow = provider.async_auth_flow(request)
    try:
        outgoing = await flow.__anext__()
        while True:
            yielded.append(outgoing)
            response = responder(outgoing)
            await anyio.sleep(0)  # a real round trip lets other flows run
            outgoing = await flow.asend(response)
    except StopAsyncIteration:
        return yielded


def _run_flow(provider, server, url=AS_URL):
    import anyio

    request = _sdk_httpx().Request("GET", url)
    return anyio.run(drive, provider, request, server)


def _seed_as(*, expires_in=3600.0, **overrides):
    """A registered DCR client with tokens for AS_URL."""
    fields = {
        "client_id": "dcr-id",
        "client": _registered_client(),
        "tokens": _tokens(),
        "expires_at": None if expires_in is None else time.time() + expires_in,
    }
    return _seed(AS_URL, **{**fields, **overrides})


def _record_json(**overrides):
    from mcp2cli.auth_store import AuthRecord

    fields = {
        "server_url": AS_URL,
        "client_id": "dcr-id",
        "client": _registered_client(),
        "tokens": _tokens(access_token="HOLDER-AT", refresh_token="HOLDER-RT"),
        "expires_at": time.time() + 3600,
    }
    return AuthRecord(**{**fields, **overrides}).model_dump_json()


@contextmanager
def _lock_holder(tmp_path, record_json=""):
    """Another process holding the lock for AS_URL; yields its release file."""
    from mcp2cli import auth_store

    ready, release = tmp_path / "holder-ready", tmp_path / "holder-release"
    holder = subprocess.Popen(
        [
            sys.executable,
            str(HOLDER),
            str(auth_store.AUTH_DIR),
            AS_URL,
            str(ready),
            str(release),
            record_json,
        ]
    )
    try:
        deadline = time.monotonic() + 10
        while not ready.exists():
            assert holder.poll() is None, "lock holder exited early"
            assert time.monotonic() < deadline, "lock holder never got the lock"
            time.sleep(0.02)
        yield release
        release.touch()
        assert holder.wait(timeout=10) == 0
    finally:
        if holder.poll() is None:
            holder.kill()
            holder.wait()


@contextmanager
def _read_only(directory):
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o500)
    try:
        yield
    finally:
        directory.chmod(0o700)


def _bytes(store):
    return store.record_path.read_bytes()


class TestBrowserCallbackEndToEnd:
    """The default flow completes a real PKCE exchange with a lazily bound listener."""

    def test_browser_redirect_completes_token_exchange(self, monkeypatch):
        import threading

        httpx = _sdk_httpx()

        provider = _build(AS_URL, interactive=True)
        registered = []
        browsers = []

        def _browser(url):
            state = httpx.URL(url).params["state"]
            redirect_uri = httpx.URL(url).params["redirect_uri"]
            thread = threading.Thread(
                target=lambda: _LOOPBACK_BROWSER.open(
                    f"{redirect_uri}?code=THE-CODE&state={state}", timeout=5
                ).read(),
                daemon=True,
            )
            thread.start()
            browsers.append(thread)
            return True

        monkeypatch.setattr(mcp2cli.webbrowser, "open", _browser)
        token_forms = []
        try:
            final = _run_flow(provider, _fake_authorization_server(token_forms, registered))[-1]
        finally:
            for thread in browsers:
                thread.join(timeout=5)

        assert len(browsers) == 1
        assert [form.get("code") for form in token_forms] == ["THE-CODE"]
        assert final.headers.get("authorization") == "Bearer TOKEN-OK"
        (redirect_uri,) = _redirect_uris(provider)
        assert registered == [[redirect_uri]]
        port = mcp2cli.urlparse(redirect_uri).port
        assert _port_bindable("127.0.0.1", port)
        record = _store(AS_URL).load()
        assert str(record.client.redirect_uris[0]) == redirect_uri
        assert record.client.client_id == record.client_id == "dcr-client"


class TestLockedAuthFlow:
    """Refresh and login happen only under the store's cross-process lock."""

    def test_valid_token_takes_no_lock_and_writes_nothing(self):
        store = _seed_as()
        before = _bytes(store)
        server = _Server()

        yielded = _run_flow(_build(AS_URL), server)

        assert len(yielded) == 1
        assert server.seen == [("resource", "Bearer AT")]
        assert not store.lock_path.exists()
        assert _bytes(store) == before

    def test_old_expired_grant_requires_login_without_guessing_token_endpoint(self):
        from mcp2cli.auth_store import AuthError, AuthFailure

        store = _seed_as(expires_in=-60, discovery=None)
        previous = _bytes(store)
        server = _Server(resource=(401,))
        with pytest.raises(AuthError) as error:
            _run_flow(_build(AS_URL), server)
        assert error.value.failure is AuthFailure.LOGIN_REQUIRED
        assert server.seen == [("resource", None)]
        assert _bytes(store) == previous

    def test_expired_token_refreshes_under_lock(self):
        _seed_as(expires_in=-60)
        provider = _build(AS_URL)
        store = provider.context.storage.store
        held_at_token = []

        def respond(request):
            if _kind(request) == "token":
                held_at_token.append(store.holds_lock)
            return server(request)

        server = _Server()
        _run_flow(provider, respond)

        assert held_at_token == [True]
        assert server.seen == [("token", None), ("resource", "Bearer NEW-AT")]
        assert store.load().tokens.access_token == "NEW-AT"
        assert not store.holds_lock

    def test_waiter_adopts_token_refreshed_by_other_process(self, tmp_path):
        import threading

        _seed_as(expires_in=-60)
        provider = _build(AS_URL)
        server = _Server()
        with _lock_holder(tmp_path, _record_json()) as release:
            timer = threading.Timer(0.3, release.touch)
            timer.start()
            try:
                yielded = _run_flow(provider, server)
            finally:
                timer.cancel()

        assert len(yielded) == 1
        assert server.seen == [("resource", "Bearer HOLDER-AT")]

    def test_401_on_unexpired_token_tries_refresh_once(self):
        store = _seed_as()
        server = _Server(resource=(401, 200))

        _run_flow(_build(AS_URL), server)

        assert server.kinds == ["resource", "token", "resource"]
        assert server.seen[-1] == ("resource", "Bearer NEW-AT")
        assert store.load().tokens.access_token == "NEW-AT"

    def test_401_without_expires_in_still_refreshes(self):
        _seed_as(expires_in=None, tokens=_tokens(expires_in=None))
        server = _Server(resource=(401, 200))

        _run_flow(_build(AS_URL), server)

        assert server.kinds == ["resource", "token", "resource"]
        assert server.seen[-1] == ("resource", "Bearer NEW-AT")

    def test_401_after_other_process_rotated_adopts_without_refresh(self):
        store = _seed_as()
        rotated = []

        def rotate(request):
            if not rotated:
                rotated.append(True)
                _seed_as(tokens=_tokens(access_token="ROTATED-AT"))

        server = _Server(resource=(401, 200), on_resource=rotate)
        _run_flow(_build(AS_URL), server)

        assert server.seen == [("resource", "Bearer AT"), ("resource", "Bearer ROTATED-AT")]
        assert store.load().tokens.access_token == "ROTATED-AT"

    def test_login_needed_noninteractive_fails_fast(self):
        from mcp2cli.auth_store import AuthError, AuthFailure

        provider = _build(AS_URL)
        server = _Server(resource=(401,))

        with pytest.raises(AuthError) as e:
            _run_flow(provider, server)

        assert e.value.failure is AuthFailure.LOGIN_REQUIRED
        assert e.value.message == (
            "login required for https://as.example.com/mcp. Run: mcp-x --auth-login"
        )
        assert server.kinds == ["resource"]
        assert not provider.context.storage.store.holds_lock

    def test_refresh_definitively_rejected_then_login_required(self):
        from mcp2cli.auth_store import AuthError, AuthFailure

        store = _seed_as(expires_in=-60)
        server = _Server(resource=(401,), token=(400, {"error": "invalid_grant"}))

        with pytest.raises(AuthError) as e:
            _run_flow(_build(AS_URL), server)

        assert e.value.failure is AuthFailure.LOGIN_REQUIRED
        assert server.kinds == ["token", "resource"]
        assert store.load().tokens is None

    def test_transient_refresh_failure_keeps_record(self):
        """Issue #59: a 5xx from the token endpoint is not 'login required'
        and must not open a browser, even when a login would be possible."""
        from mcp2cli.auth_store import AuthError, AuthFailure

        store = _seed_as(expires_in=-60)
        before = _bytes(store)
        provider = _build(AS_URL, interactive=True)
        prepared = []

        async def _spy():
            prepared.append(True)

        provider._prepare_login = _spy
        server = _Server(resource=(401,), token=(503, {}))

        with pytest.raises(AuthError) as e:
            _run_flow(provider, server)

        assert e.value.failure is AuthFailure.REFRESH_UNAVAILABLE
        assert e.value.message == (
            f"token refresh for {AS_URL} failed temporarily (HTTP 503); "
            "stored credentials were kept, retry later"
        )
        assert server.seen == [("token", None), ("resource", None)]
        assert prepared == []
        assert _bytes(store) == before
        assert not provider.context.storage.store.holds_lock

    @needs_posix_permissions
    def test_expired_on_readonly_store_sends_no_refresh(self):
        from mcp2cli.auth_store import AuthError, AuthFailure

        store = _seed_as(expires_in=-60)
        before = _bytes(store)
        server = _Server()

        with _read_only(store.directory):
            with pytest.raises(AuthError) as e:
                _run_flow(_build(AS_URL), server)

        assert e.value.failure is AuthFailure.STORE_NOT_WRITABLE
        assert e.value.message == (
            f"cannot write OAuth credentials to {store.directory}; allow writes "
            "to it or set MCP2CLI_AUTH_DIR. Stored credentials were left untouched."
        )
        assert server.seen == []
        assert _bytes(store) == before

    @needs_posix_permissions
    def test_valid_token_on_readonly_store_works(self):
        store = _seed_as()
        server = _Server()

        with _read_only(store.directory):
            yielded = _run_flow(_build(AS_URL), server)

        assert len(yielded) == 1
        assert server.seen == [("resource", "Bearer AT")]

    def test_lock_timeout_is_login_required(self, tmp_path, monkeypatch):
        from mcp2cli.auth_store import AuthError, AuthFailure

        monkeypatch.setattr(mcp2cli, "LOCK_WAIT_NONINTERACTIVE", 0.3)
        store = _seed_as(expires_in=-60)
        before = _bytes(store)
        server = _Server()

        with _lock_holder(tmp_path):
            started = time.monotonic()
            with pytest.raises(AuthError) as e:
                _run_flow(_build(AS_URL), server)
            waited = time.monotonic() - started

        assert e.value.failure is AuthFailure.LOGIN_REQUIRED
        assert e.value.message == (
            f"another mcp2cli process is holding the login for {AS_URL}; "
            f"retry, or run: {LOGIN_HINT}"
        )
        assert waited < 5
        assert server.seen == []
        assert _bytes(store) == before

    def test_401_with_refresh_token_but_no_client_is_login_required(self):
        """A record with a refresh token but no client cannot refresh: the
        flow must not keep re-sending the request for a refresh it cannot do."""
        from mcp2cli.auth_store import AuthError, AuthFailure

        store = _seed(AS_URL, tokens=_tokens(), expires_at=time.time() + 3600)
        before = _bytes(store)
        server = _Server(resource=(401,))

        with pytest.raises(AuthError) as e:
            _run_flow(_build(AS_URL), server)

        assert e.value.failure is AuthFailure.LOGIN_REQUIRED
        assert server.kinds == ["resource"]
        assert _bytes(store) == before

    def test_exception_during_login_releases_lock_and_keeps_record(self):
        store = _seed_as(tokens=_tokens(refresh_token=None))
        before = _bytes(store)
        provider = _build(AS_URL, interactive=True)

        async def _interrupt():
            raise KeyboardInterrupt

        provider._prepare_login = _interrupt

        with pytest.raises(KeyboardInterrupt):
            _run_flow(provider, _Server(resource=(401,)))

        assert not provider.context.storage.store.holds_lock
        other = _store(AS_URL)
        other.acquire(0.5)
        other.release()
        assert _bytes(store) == before

    def test_interactive_login_prepares_before_registration(self):
        provider = _build(AS_URL, interactive=True)
        server = _Server(resource=(401,))
        original = provider._prepare_login

        async def _spy():
            server.seen.append(("prepare", None))
            await original()

        async def _stop(url):
            server.seen.append(("redirect", None))
            raise RuntimeError("stop before the browser")

        provider._prepare_login = _spy
        provider.context.redirect_handler = _stop

        with pytest.raises(RuntimeError, match="stop before the browser"):
            _run_flow(provider, server)

        kinds = server.kinds
        assert kinds.index("prepare") < kinds.index("register") < kinds.index("redirect")
        assert kinds[0] == "resource"
        assert provider._listener is None
        assert not provider.context.storage.store.holds_lock

    def test_noninteractive_scope_step_up_is_login_required(self):
        """The 403 path reaches the authorization request without a 401;
        a non-interactive run must fail there instead of opening a browser."""
        from mcp2cli.auth_store import AuthError, AuthFailure

        httpx = _sdk_httpx()
        _seed_as()
        provider = _build(AS_URL)
        opened = []
        provider.context.redirect_handler = opened.append
        server = _Server()

        def respond(request):
            if _kind(request) == "resource":
                server.seen.append(("resource", request.headers.get("authorization")))
                return httpx.Response(
                    403,
                    headers={"WWW-Authenticate": 'Bearer error="insufficient_scope", scope="more"'},
                    request=request,
                )
            return server(request)

        with pytest.raises(AuthError) as e:
            _run_flow(provider, respond)

        assert e.value.failure is AuthFailure.LOGIN_REQUIRED
        assert opened == []
        assert not provider.context.storage.store.holds_lock


class TestConcurrentFlowsOnOneProvider:
    """The transport runs several auth flows on one provider at once."""

    def test_two_flows_on_expired_token_refresh_once(self):
        import anyio

        httpx = _sdk_httpx()
        _seed_as(expires_in=-60)
        provider = _build(AS_URL)
        store = provider.context.storage.store
        held_at_token = []

        def respond(request):
            if _kind(request) == "token":
                held_at_token.append(store.holds_lock)
            return server(request)

        server = _Server()

        async def _both():
            async with anyio.create_task_group() as tg:
                for _ in range(2):
                    tg.start_soon(drive, provider, httpx.Request("GET", AS_URL), respond)

        anyio.run(_both)

        assert server.kinds.count("token") == 1
        assert held_at_token == [True]
        resources = [auth for kind, auth in server.seen if kind == "resource"]
        assert resources == ["Bearer NEW-AT", "Bearer NEW-AT"]
        assert not store.holds_lock
        other = _store(AS_URL)
        other.acquire(0.5)
        other.release()

    def test_sdk_never_refreshes_without_the_lock(self):
        """A token that expires between the flow's check and the SDK's own
        check must not be refreshed by the SDK outside the lock.

        The record carries the issuer metadata a real login stores: mcp 2.4
        refreshes before the request only when it knows the issuer, so
        without it the SDK would not attempt the refresh this test guards.
        """
        from mcp.shared.auth import OAuthMetadata

        _seed_as(
            expires_in=-60,
            discovery={
                "auth_server_url": "https://as.example.com",
                "oauth_metadata": OAuthMetadata(
                    issuer="https://as.example.com",
                    authorization_endpoint="https://as.example.com/authorize",
                    token_endpoint="https://as.example.com/token",
                ),
            },
        )
        provider = _build(AS_URL)
        store = provider.context.storage.store
        real_is_valid = provider.context.is_token_valid
        calls = []

        def valid_at_first_check():
            calls.append(True)
            return len(calls) == 1 or real_is_valid()

        provider.context.is_token_valid = valid_at_first_check
        held_at_token = []

        def respond(request):
            if _kind(request) == "token":
                held_at_token.append(store.holds_lock)
            return server(request)

        server = _Server()
        _run_flow(provider, respond)

        assert held_at_token == [True]
        assert server.seen == [("token", None), ("resource", "Bearer NEW-AT")]
        assert not store.holds_lock

    def test_flow_that_changes_nothing_leaves_the_login_listener_open(self):
        """Another flow on the provider may be mid-login with the listener
        bound; a flow that only sent a valid token must not close it."""
        _seed_as()
        provider = _build(AS_URL)
        closed = []

        class _Listener:
            def server_close(self):
                closed.append(True)

        provider._listener = _Listener()
        _run_flow(provider, _Server())

        assert closed == []
        assert provider._listener is not None

    def test_sdk_refresh_entry_point_refuses(self):
        import anyio

        provider = _build(AS_URL)
        with pytest.raises(mcp2cli._RefreshNeeded):
            anyio.run(provider._refresh_token)


class TestClientCredentialsLockedFlow:
    @needs_posix_permissions
    def test_readonly_store_fetches_in_memory(self):
        from mcp2cli.auth_store import AuthStore

        directory = AuthStore(AS_URL).directory
        provider = _build(AS_URL, client_id="my-id", client_secret="my-secret")
        server = _Server(resource=(401, 200), token=(200, {**_NEW_TOKENS, "refresh_token": None}))

        with _read_only(directory):
            _run_flow(provider, server)

        assert server.seen[0] == ("resource", None)
        assert server.seen[-1] == ("resource", "Bearer NEW-AT")
        assert list(directory.iterdir()) == []

    def test_failed_refresh_falls_back_to_the_grant(self):
        """Client credentials have nothing to lose: a refresh that fails
        temporarily is followed by a fresh grant, not an error."""
        _seed(
            AS_URL,
            client_id="my-id",
            tokens=_tokens(access_token="OLD-AT", refresh_token="OLD-RT"),
            expires_at=time.time() - 60,
        )
        provider = _build(AS_URL, client_id="my-id", client_secret="my-secret")
        httpx = _sdk_httpx()
        grants = []

        def respond(request):
            if _kind(request) == "token":
                grant = httpx.QueryParams(request.content.decode()).get("grant_type")
                grants.append(grant)
                server.seen.append(("token", grant))
                if grant == "refresh_token":
                    return httpx.Response(503, json={}, request=request)
                payload = {**_NEW_TOKENS, "refresh_token": None}
                return httpx.Response(200, json=payload, request=request)
            if _kind(request) == "resource":
                server.seen.append(("resource", request.headers.get("authorization")))
                ok = request.headers.get("authorization") == "Bearer NEW-AT"
                return httpx.Response(
                    200 if ok else 401,
                    json={},
                    headers={} if ok else {"WWW-Authenticate": f'Bearer resource_metadata="{_PRM_URL}"'},
                    request=request,
                )
            return server(request)

        server = _Server()
        _run_flow(provider, respond)

        assert grants == ["refresh_token", "client_credentials"]
        assert server.seen[-1] == ("resource", "Bearer NEW-AT")
        assert not provider.context.storage.store.holds_lock

    def test_never_raises_login_required(self):
        provider = _build(AS_URL, client_id="my-id", client_secret="my-secret")
        server = _Server(resource=(401,), token=(200, {**_NEW_TOKENS, "refresh_token": None}))

        yielded = _run_flow(provider, server)

        assert server.kinds[0] == "resource"
        assert "token" in server.kinds
        assert yielded
        assert not provider.context.storage.store.holds_lock


_SANDBOX_CHILD = """
import sys

import anyio

import mcp2cli
from mcp.shared import _httpx_utils

httpx = getattr(_httpx_utils, "httpx2", None) or _httpx_utils.httpx
url = sys.argv[1]
provider = mcp2cli.build_oauth_provider(
    url, client_id="AgentGateway", interactive=False, login_hint="mcp-x --auth-login"
)


async def main():
    flow = provider.async_auth_flow(httpx.Request("GET", url))
    request = await flow.__anext__()
    print(request.headers.get("authorization"))
    await flow.aclose()


anyio.run(main)
"""


@pytest.mark.skipif(
    sys.platform != "darwin" or not shutil.which("sandbox-exec"), reason="macOS seatbelt"
)
def test_valid_token_in_sandbox_without_writes_or_listen(tmp_path):
    store = _seed(
        AS_URL,
        client_id="AgentGateway",
        tokens=_tokens(),
        expires_at=time.time() + 3600,
    )
    auth_dir = os.path.realpath(store.directory)
    profile = (
        "(version 1)(allow default)(deny network-bind)"
        f'(deny file-write* (subpath "{auth_dir}"))'
    )
    env = {
        **os.environ,
        "MCP2CLI_AUTH_DIR": str(store.directory),
        "MCP2CLI_CACHE_DIR": str(tmp_path / "cache"),
    }

    result = subprocess.run(
        ["sandbox-exec", "-p", profile, sys.executable, "-c", _SANDBOX_CHILD, AS_URL],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "Bearer AT"
    assert not store.lock_path.exists()


# ---------------------------------------------------------------------------
# Login hint, --auth-* flags, exit codes
# ---------------------------------------------------------------------------


def _pre(*argv):
    pre = mcp2cli._build_main_parser()
    return pre.parse_known_args(list(argv))[0]


class TestLoginHint:
    def test_wrapper_command_wins(self, monkeypatch):
        monkeypatch.setenv("MCP2CLI_COMMAND", "mcp-jira")
        args = _pre("--mcp", "https://h/mcp", "--oauth")
        assert mcp2cli._login_hint(args, "petstore") == "mcp-jira --auth-login"

    def test_baked_name(self, monkeypatch):
        monkeypatch.delenv("MCP2CLI_COMMAND", raising=False)
        args = _pre("--mcp", "https://h/mcp", "--oauth")
        assert mcp2cli._login_hint(args, "petstore") == "mcp2cli @petstore --auth-login"

    def test_empty_wrapper_command_is_ignored(self, monkeypatch):
        monkeypatch.setenv("MCP2CLI_COMMAND", "")
        args = _pre("--mcp", "https://h/mcp", "--oauth")
        assert mcp2cli._login_hint(args, "petstore") == "mcp2cli @petstore --auth-login"

    def test_raw_flags(self, monkeypatch):
        monkeypatch.delenv("MCP2CLI_COMMAND", raising=False)
        args = _pre(
            "--mcp", "https://h/mcp", "--oauth", "--oauth-client-id", "AgentGateway"
        )
        assert mcp2cli._login_hint(args, None) == (
            "mcp2cli --mcp https://h/mcp --oauth --oauth-client-id AgentGateway "
            "--auth-login"
        )

    def test_literal_secret_is_masked(self, monkeypatch):
        monkeypatch.delenv("MCP2CLI_COMMAND", raising=False)
        args = _pre(
            "--mcp", "https://h/mcp", "--oauth-client-id", "id",
            "--oauth-client-secret", "hunter2",
        )
        hint = mcp2cli._login_hint(args, None)
        assert "--oauth-client-secret '<client-secret>'" in hint
        assert "hunter2" not in hint

    def test_secret_reference_is_kept(self, monkeypatch):
        monkeypatch.delenv("MCP2CLI_COMMAND", raising=False)
        args = _pre(
            "--mcp", "https://h/mcp", "--oauth-client-id", "id",
            "--oauth-client-secret", "env:SECRET",
        )
        assert "--oauth-client-secret env:SECRET" in mcp2cli._login_hint(args, None)

    def test_other_oauth_flags_as_typed(self, monkeypatch):
        monkeypatch.delenv("MCP2CLI_COMMAND", raising=False)
        args = _pre(
            "--graphql", "https://h/graphql", "--oauth", "--oauth-scope", "read write",
            "--oauth-redirect-uri", "http://localhost:3334/cb",
            "--oauth-flow", "authorization_code", "--oauth-manual-callback",
        )
        assert mcp2cli._login_hint(args, None) == (
            "mcp2cli --graphql https://h/graphql --oauth --oauth-scope 'read write' "
            "--oauth-redirect-uri http://localhost:3334/cb "
            "--oauth-flow authorization_code --oauth-manual-callback --auth-login"
        )

    def test_spec_with_base_url(self, monkeypatch):
        monkeypatch.delenv("MCP2CLI_COMMAND", raising=False)
        args = _pre("--spec", "./spec.json", "--base-url", "https://api.h", "--oauth")
        assert mcp2cli._login_hint(args, None) == (
            "mcp2cli --spec ./spec.json --base-url https://api.h --oauth --auth-login"
        )


class TestIsInteractive:
    def test_flags_force_interactive(self, monkeypatch):
        monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
        assert mcp2cli._is_interactive(_pre("--auth-login")) is True
        assert mcp2cli._is_interactive(_pre("--oauth-manual-callback")) is True
        assert mcp2cli._is_interactive(_pre("--oauth")) is False

    def test_needs_both_streams_to_be_ttys(self, monkeypatch):
        args = _pre("--oauth")
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
        monkeypatch.setattr(sys.stderr, "isatty", lambda: True, raising=False)
        assert mcp2cli._is_interactive(args) is True
        monkeypatch.setattr(sys.stderr, "isatty", lambda: False, raising=False)
        assert mcp2cli._is_interactive(args) is False


def _cli(monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["mcp2cli", *argv])
    with pytest.raises(SystemExit) as e:
        mcp2cli.main()
    return e.value.code


def _no_network(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("network used")

    from mcp.shared import _httpx_utils

    monkeypatch.setattr(_httpx_utils, "create_mcp_http_client", boom)
    httpx = _sdk_httpx()
    monkeypatch.setattr(httpx.Client, "send", boom)
    monkeypatch.setattr(httpx.AsyncClient, "send", boom)


class TestAuthFlags:
    def test_status_absent_exits_3_and_prints_absent(self, monkeypatch, capsys):
        _no_network(monkeypatch)
        code = _cli(monkeypatch, "--mcp", URL, "--oauth", "--auth-status")
        assert code == 3
        assert capsys.readouterr().out == "absent\n"

    def test_status_makes_no_network_call(self, monkeypatch, capsys):
        _seed(client_id="x", tokens=_tokens(), expires_at=time.time() - 60)
        _no_network(monkeypatch)
        code = _cli(monkeypatch, "--mcp", URL, "--oauth", "--auth-status")
        # client "x" is not the registered client (none): the record is not ours
        assert code == 3
        assert capsys.readouterr().out == "absent\n"

    def _spy_provider(self, monkeypatch):
        calls = []
        real = mcp2cli.build_oauth_provider
        monkeypatch.setattr(
            mcp2cli, "build_oauth_provider",
            lambda *a, **k: calls.append(1) or real(*a, **k),
        )
        monkeypatch.delenv("SOME_UNSET_VAR", raising=False)
        return calls

    def test_status_needs_no_secret_and_builds_no_provider(self, monkeypatch, capsys):
        _seed(client_id="AgentGateway", tokens=_tokens(), expires_at=time.time() + 600)
        calls = self._spy_provider(monkeypatch)
        code = _cli(
            monkeypatch, "--mcp", URL, "--oauth-client-id", "AgentGateway",
            "--oauth-client-secret", "env:SOME_UNSET_VAR", "--auth-status",
        )
        assert (code, capsys.readouterr().out) == (0, "valid\n")
        code = _cli(
            monkeypatch, "--mcp", URL, "--oauth-client-id", "other",
            "--oauth-client-secret", "env:SOME_UNSET_VAR", "--auth-status",
        )
        # Client credentials can always fetch a token: renewable, not absent.
        assert (code, capsys.readouterr().out) == (0, "refreshable\n")
        assert calls == []

    def test_status_ignores_flow_validation(self, monkeypatch, capsys):
        calls = self._spy_provider(monkeypatch)
        code = _cli(
            monkeypatch, "--mcp", URL, "--oauth",
            "--oauth-flow", "client_credentials", "--auth-status",
        )
        assert (code, capsys.readouterr().out) == (0, "refreshable\n")
        assert calls == []

    def test_logout_needs_no_secret_and_builds_no_provider(self, monkeypatch, capsys):
        store = _seed(client_id="AgentGateway", tokens=_tokens())
        calls = self._spy_provider(monkeypatch)
        code = _cli(
            monkeypatch, "--mcp", URL, "--oauth-client-id", "AgentGateway",
            "--oauth-client-secret", "env:SOME_UNSET_VAR", "--auth-logout",
        )
        assert code == 0
        assert not store.record_path.exists()
        assert calls == []

    def test_status_valid_exits_0(self, monkeypatch, capsys):
        _seed(client_id="AgentGateway", tokens=_tokens(), expires_at=time.time() + 600)
        _no_network(monkeypatch)
        code = _cli(
            monkeypatch, "--mcp", URL, "--oauth-client-id", "AgentGateway",
            "--auth-status",
        )
        assert code == 0
        assert capsys.readouterr().out == "valid\n"

    def test_status_refreshable_exits_0(self, monkeypatch, capsys):
        _seed(client_id="AgentGateway", tokens=_tokens(), expires_at=time.time() - 60)
        _no_network(monkeypatch)
        code = _cli(
            monkeypatch, "--mcp", URL, "--oauth-client-id", "AgentGateway",
            "--auth-status",
        )
        assert code == 0
        assert capsys.readouterr().out == "refreshable\n"

    def test_status_uses_registered_client_without_client_id_flag(
        self, monkeypatch, capsys
    ):
        _seed(
            client_id="dcr-id", client=_registered_client(),
            tokens=_tokens(), expires_at=time.time() + 600,
        )
        _no_network(monkeypatch)
        assert _cli(monkeypatch, "--mcp", URL, "--oauth", "--auth-status") == 0
        assert capsys.readouterr().out == "valid\n"

    def test_status_for_another_client_is_absent(self, monkeypatch, capsys):
        _seed(client_id="dcr-id", tokens=_tokens(), expires_at=time.time() + 600)
        _no_network(monkeypatch)
        code = _cli(
            monkeypatch, "--mcp", URL, "--oauth-client-id", "other", "--auth-status"
        )
        assert code == 3
        assert capsys.readouterr().out == "absent\n"

    def test_status_ignores_a_token_from_the_other_grant(self, monkeypatch, capsys):
        _seed(
            client_id="AgentGateway", grant_type="client_credentials",
            tokens=_tokens(), expires_at=time.time() + 600,
        )
        _no_network(monkeypatch)
        code = _cli(
            monkeypatch, "--mcp", URL, "--oauth-client-id", "AgentGateway",
            "--auth-status",
        )
        assert code == 3
        assert capsys.readouterr().out == "absent\n"

    def test_logout_deletes_record_and_is_idempotent(self, monkeypatch, capsys):
        store = _seed(client_id="x", tokens=_tokens())
        for _ in range(2):
            assert _cli(monkeypatch, "--mcp", URL, "--oauth", "--auth-logout") == 0
            assert capsys.readouterr().err == f"logged out: {URL}\n"
            assert not store.record_path.exists()

    @pytest.mark.parametrize("flag", ["--auth-login", "--auth-status", "--auth-logout"])
    def test_flags_require_oauth(self, monkeypatch, capsys, flag):
        assert _cli(monkeypatch, "--mcp", URL, flag) == 1
        assert "Error: --auth-* flags require --oauth" in capsys.readouterr().err

    def test_flags_are_mutually_exclusive(self, monkeypatch, capsys):
        code = _cli(
            monkeypatch, "--mcp", URL, "--oauth", "--auth-login", "--auth-status"
        )
        assert code == 2

    def test_login_forces_interactive_without_tty(self, monkeypatch, capsys):
        seen = {}
        real = mcp2cli.build_oauth_provider

        def spy(*args, **kwargs):
            seen.update(kwargs)
            return real(*args, **kwargs)

        async def probe(provider, url):
            seen["probed"] = url

        monkeypatch.setattr(mcp2cli, "build_oauth_provider", spy)
        monkeypatch.setattr(mcp2cli, "auth_probe", probe)
        monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
        monkeypatch.setenv("MCP2CLI_COMMAND", "mcp-jira")

        assert _cli(monkeypatch, "--mcp", URL, "--oauth", "--auth-login") == 0
        assert seen["interactive"] is True
        assert seen["login_hint"] == "mcp-jira --auth-login"
        assert seen["probed"] == URL
        assert capsys.readouterr().err == f"logged in: {URL}\n"

    def test_login_failure_exits_with_its_code(self, monkeypatch, capsys):
        from mcp2cli.auth_store import AuthError, AuthFailure

        async def probe(provider, url):
            raise AuthError(AuthFailure.STORE_NOT_WRITABLE, "cannot write")

        monkeypatch.setattr(mcp2cli, "auth_probe", probe)
        assert _cli(monkeypatch, "--mcp", URL, "--oauth", "--auth-login") == 4
        assert capsys.readouterr().err == "Error: cannot write\n"

    def _call_through_provider(self, monkeypatch, server_url):
        """Replace the MCP handler with one that drives the real provider."""

        def handle(source, *args, oauth_provider=None, **kwargs):
            async def run():
                await drive(
                    oauth_provider, _sdk_httpx().Request("GET", source),
                    _Server(resource=(401,)),
                )

            mcp2cli._run_mcp_clean(run, source)

        monkeypatch.setattr(mcp2cli, "handle_mcp", handle)
        monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)

    def test_noninteractive_call_exits_3_with_hint(self, monkeypatch, capsys):
        self._call_through_provider(monkeypatch, AS_URL)
        monkeypatch.setenv("MCP2CLI_COMMAND", "mcp-jira")
        code = _cli(monkeypatch, "--mcp", AS_URL, "--oauth", "--list")
        assert code == 3
        assert capsys.readouterr().err == (
            f"Error: login required for {AS_URL}. Run: mcp-jira --auth-login\n"
        )

    @needs_posix_permissions
    def test_store_not_writable_exits_4(self, monkeypatch, capsys):
        store = _seed_as(expires_in=-60)
        self._call_through_provider(monkeypatch, AS_URL)
        with _read_only(store.directory):
            code = _cli(monkeypatch, "--mcp", AS_URL, "--oauth", "--list")
        assert code == 4
        assert capsys.readouterr().err.startswith(
            f"Error: cannot write OAuth credentials to {store.directory}"
        )


class TestClientCredentialsStatus:
    """--auth-status reports client credentials as valid or renewable (spec)."""

    def test_valid_stored_token(self, monkeypatch, capsys):
        _seed(client_id="my-id", tokens=_tokens(refresh_token=None), expires_at=time.time() + 600)
        _no_network(monkeypatch)
        monkeypatch.delenv("SOME_UNSET_VAR", raising=False)
        code = _cli(
            monkeypatch, "--mcp", URL, "--oauth-client-id", "my-id",
            "--oauth-client-secret", "env:SOME_UNSET_VAR", "--auth-status",
        )
        assert (code, capsys.readouterr().out) == (0, "valid\n")

    @pytest.mark.parametrize(
        "record",
        [
            None,
            {"client_id": "my-id", "tokens": "expired"},
            {"client_id": "another-id", "tokens": "valid"},
        ],
    )
    def test_anything_else_is_refreshable(self, monkeypatch, capsys, record):
        if record is not None:
            expires_at = time.time() + (600 if record["tokens"] == "valid" else -60)
            _seed(
                client_id=record["client_id"],
                tokens=_tokens(refresh_token=None),
                expires_at=expires_at,
            )
        _no_network(monkeypatch)
        code = _cli(
            monkeypatch, "--mcp", URL, "--oauth-client-id", "my-id",
            "--oauth-client-secret", "literal", "--auth-status",
        )
        assert (code, capsys.readouterr().out) == (0, "refreshable\n")

    def test_explicit_flow_is_client_credentials(self, monkeypatch, capsys):
        _no_network(monkeypatch)
        code = _cli(
            monkeypatch, "--mcp", URL, "--oauth-client-id", "my-id",
            "--oauth-client-secret", "literal",
            "--oauth-flow", "client_credentials", "--auth-status",
        )
        assert (code, capsys.readouterr().out) == (0, "refreshable\n")

    def test_authorization_code_with_secret_is_still_a_user_login(self, monkeypatch, capsys):
        _no_network(monkeypatch)
        code = _cli(
            monkeypatch, "--mcp", URL, "--oauth-client-id", "my-id",
            "--oauth-client-secret", "literal",
            "--oauth-flow", "authorization_code", "--auth-status",
        )
        assert (code, capsys.readouterr().out) == (3, "absent\n")


# ---------------------------------------------------------------------------
# CLI through the real transports (no network: every client factory is mocked)
# ---------------------------------------------------------------------------


def _route_clients(monkeypatch, responder):
    """Send every HTTP client mcp2cli builds, streamable and SSE, to *responder*.

    ``_streamable_streams`` and ``auth_probe`` look the SDK's client factory
    up when called; ``sse_client`` binds it as a default argument, so it is
    handed the same factory explicitly.
    """
    from mcp.client import sse
    from mcp.shared import _httpx_utils

    httpx = _sdk_httpx()

    def factory(headers=None, timeout=None, auth=None):
        return httpx.AsyncClient(
            transport=httpx.MockTransport(responder),
            headers=headers,
            auth=auth,
            follow_redirects=True,
        )

    real_sse = sse.sse_client
    monkeypatch.setattr(_httpx_utils, "create_mcp_http_client", factory)
    monkeypatch.setattr(
        sse,
        "sse_client",
        lambda url, **kwargs: real_sse(url, httpx_client_factory=factory, **kwargs),
    )


def _mcp_endpoint(server):
    """*server*, with the SSE transport's GET on the MCP URL answered 405."""
    httpx = _sdk_httpx()

    def respond(request):
        if _kind(request) == "resource" and request.method == "GET":
            server.seen.append(("sse", request.headers.get("authorization")))
            return httpx.Response(405, request=request)
        return server(request)

    return respond


class TestAuthErrorStopsTransportFallback:
    """An auth failure on the streamable transport is final under
    ``--transport auto``: no second locked flow over SSE."""

    @pytest.fixture(autouse=True)
    def _noninteractive(self, monkeypatch):
        monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
        monkeypatch.setenv("MCP2CLI_COMMAND", "mcp-jira")
        monkeypatch.delenv("MCP2CLI_DEBUG", raising=False)

    @pytest.mark.parametrize(
        "argv", [["--list"], ["--schema", "anything"]], ids=["run_mcp_http", "fetch_tools"]
    )
    def test_login_required_exits_3_after_one_flow(self, monkeypatch, capsys, argv):
        server = _Server(resource=(401,))
        _route_clients(monkeypatch, _mcp_endpoint(server))

        code = _cli(monkeypatch, "--mcp", AS_URL, "--oauth", *argv)

        assert code == 3
        assert (
            f"Error: login required for {AS_URL}. Run: mcp-jira --auth-login\n"
            in capsys.readouterr().err
        )
        assert server.kinds == ["resource"]

    def test_transient_refresh_failure_refreshes_once(self, monkeypatch, capsys):
        store = _seed_as(expires_in=-60)
        before = _bytes(store)
        server = _Server(resource=(401,), token=(503, {}))
        _route_clients(monkeypatch, _mcp_endpoint(server))

        code = _cli(monkeypatch, "--mcp", AS_URL, "--oauth", "--list")

        assert code == 5
        assert server.kinds.count("token") == 1
        assert "sse" not in server.kinds
        assert _bytes(store) == before

    @pytest.mark.parametrize("source", ["--spec", "--graphql"])
    def test_http_login_required_uses_auth_exit_code(self, monkeypatch, capsys, source):
        server = _Server(resource=(401,))
        _route_clients(monkeypatch, server)
        assert _cli(monkeypatch, source, AS_URL, "--oauth", "--list") == 3
        assert "mcp-jira --auth-login" in capsys.readouterr().err
        assert server.kinds == ["resource"]

    def test_failed_save_after_refresh_reports_store_error(self, monkeypatch, capsys):
        from mcp2cli import auth_store

        store = _seed_as(expires_in=-60)
        before = _bytes(store)
        server = _Server()
        _route_clients(monkeypatch, server)

        def denied(path, text):
            raise PermissionError("write denied")

        monkeypatch.setattr(auth_store, "atomic_write_text", denied)
        assert _cli(monkeypatch, "--spec", AS_URL, "--oauth", "--list") == 4
        assert "cannot write OAuth credentials" in capsys.readouterr().err
        assert server.kinds == ["token"]
        assert _bytes(store) == before


class TestAuthLoginOutcome:
    """--auth-login succeeds only when a login is actually stored."""

    @pytest.fixture(autouse=True)
    def _env(self, monkeypatch):
        monkeypatch.delenv("MCP2CLI_COMMAND", raising=False)
        monkeypatch.delenv("MCP2CLI_DEBUG", raising=False)

    def test_valid_login_succeeds(self, monkeypatch, capsys):
        _seed_as()
        server = _Server(resource=(200,))
        _route_clients(monkeypatch, server)

        assert _cli(monkeypatch, "--mcp", AS_URL, "--oauth", "--auth-login") == 0
        assert capsys.readouterr().err == f"logged in: {AS_URL}\n"
        assert server.seen == [("resource", "Bearer AT")]

    def test_server_error_is_not_a_login(self, monkeypatch, capsys):
        server = _Server(resource=(503,))
        _route_clients(monkeypatch, server)

        code = _cli(monkeypatch, "--mcp", AS_URL, "--oauth", "--auth-login")

        assert code == 1
        assert capsys.readouterr().err == (
            f"Error: login for {AS_URL} did not complete: the server answered "
            "HTTP 503; nothing was stored\n"
        )
        assert not _store(AS_URL).record_path.exists()

    def test_no_authorization_request_is_not_a_login(self, monkeypatch, capsys):
        server = _Server(resource=(405,))
        _route_clients(monkeypatch, server)

        code = _cli(monkeypatch, "--mcp", AS_URL, "--oauth", "--auth-login")

        assert code == 1
        assert capsys.readouterr().err == (
            f"Error: login for {AS_URL} did not complete: the server answered "
            "HTTP 405 and did not request authorization; nothing was stored\n"
        )
        assert not _store(AS_URL).record_path.exists()

    def test_401_after_login_did_not_complete(self, monkeypatch, capsys):
        httpx = _sdk_httpx()
        monkeypatch.setattr(mcp2cli, "_find_free_port", lambda: 45679)
        real_build = mcp2cli.build_oauth_provider

        def build(*args, **kwargs):
            provider = real_build(*args, **kwargs)
            original = provider.context.redirect_handler

            async def paste_callback(url):
                await original(url)
                state = httpx.URL(url).params["state"]
                monkeypatch.setattr(
                    sys, "stdin",
                    io.StringIO(f"http://127.0.0.1:45679/callback?code=C&state={state}\n"),
                )

            provider.context.redirect_handler = paste_callback
            return provider

        monkeypatch.setattr(mcp2cli, "build_oauth_provider", build)
        server = _Server(resource=(401,))
        _route_clients(monkeypatch, server)

        code = _cli(
            monkeypatch, "--mcp", AS_URL, "--oauth", "--oauth-manual-callback",
            "--auth-login",
        )

        assert code == 1
        assert capsys.readouterr().err.endswith(
            f"Error: login for {AS_URL} did not complete: the server still answered "
            "HTTP 401 after authorization; check the server and the --oauth-* options\n"
        )
        assert server.kinds.count("token") == 1

    def test_connection_error_is_one_clean_line(self, monkeypatch, capsys):
        httpx = _sdk_httpx()

        def refuse(request):
            raise httpx.ConnectError("connection refused", request=request)

        _route_clients(monkeypatch, refuse)

        code = _cli(monkeypatch, "--mcp", AS_URL, "--oauth", "--auth-login")

        assert code == 1
        err = capsys.readouterr().err
        assert "Traceback" not in err
        assert err.startswith("Error: ")
        assert "connection refused" in err
        assert err.count("\n") == 1


class TestAuthLogoutGuarded:
    @needs_posix_permissions
    def test_read_only_store_exits_4(self, monkeypatch, capsys):
        store = _seed_as()
        with _read_only(store.directory):
            code = _cli(monkeypatch, "--mcp", AS_URL, "--oauth", "--auth-logout")
        assert code == 4
        assert capsys.readouterr().err.startswith(
            f"Error: cannot write OAuth credentials to {store.directory}"
        )
        assert store.record_path.exists()

    def test_waits_for_the_lock_and_names_the_login(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(mcp2cli, "LOCK_WAIT_NONINTERACTIVE", 0.3)
        monkeypatch.setenv("MCP2CLI_COMMAND", "mcp-jira")
        store = _seed_as()
        with _lock_holder(tmp_path):
            code = _cli(monkeypatch, "--mcp", AS_URL, "--oauth", "--auth-logout")
        assert code == 3
        assert capsys.readouterr().err == (
            f"Error: another mcp2cli process is holding the login for {AS_URL}; "
            "retry, or run: mcp-jira --auth-login\n"
        )
        assert store.record_path.exists()

    def test_deletes_under_the_lock(self, monkeypatch, capsys):
        from mcp2cli.auth_store import AuthStore

        store = _seed_as()
        held = []
        real_delete = AuthStore.delete

        def delete(self):
            held.append(self.holds_lock)
            real_delete(self)

        monkeypatch.setattr(AuthStore, "delete", delete)
        assert _cli(monkeypatch, "--mcp", AS_URL, "--oauth", "--auth-logout") == 0
        assert held == [True]
        assert not store.record_path.exists()
        other = _store(AS_URL)
        other.acquire(0.5)
        other.release()
