"""Tests for OAuth support."""

import io
import json
import os
import subprocess
import sys
import time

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
    store.save(AuthRecord(server_url=url, **fields))
    return store


def _redirect_uris(provider):
    return [str(u) for u in provider.context.client_metadata.redirect_uris]


def _initialize(provider):
    import anyio

    anyio.run(provider._initialize)


def _no_http_server(*args, **kwargs):
    raise AssertionError("must not bind a local HTTP server")


class TestRecordTokenStorage:
    """The SDK's TokenStorage, backed by one AuthRecord per server."""

    def test_static_client_never_written(self):
        import anyio

        store = _store()
        storage = mcp2cli.RecordTokenStorage(
            store, _static_client("AgentGateway", client_secret="S")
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
        storage = mcp2cli.RecordTokenStorage(_store(), _static_client("new"))

        assert anyio.run(storage.get_tokens) is None
        assert storage.expires_at is None

    def test_dynamic_client_roundtrip(self):
        import anyio

        storage = mcp2cli.RecordTokenStorage(_store(), None)
        anyio.run(storage.set_client_info, _registered_client())

        fresh = mcp2cli.RecordTokenStorage(_store(), None)
        assert anyio.run(fresh.get_client_info) == _registered_client()
        assert fresh.client_id == "dcr-id"
        assert fresh.registered_redirect_uri == REGISTERED_URI

    def test_set_tokens_records_absolute_expiry(self):
        """Issue #50: the absolute expiry survives into the next process."""
        import anyio

        storage = mcp2cli.RecordTokenStorage(_store(), None)
        before = time.time()
        anyio.run(storage.set_tokens, _tokens(expires_in=3600))
        after = time.time()

        fresh = mcp2cli.RecordTokenStorage(_store(), None)
        assert before + 3600 <= fresh.expires_at <= after + 3600

    def test_set_tokens_without_expires_in(self):
        import anyio

        _seed(tokens=_tokens(), expires_at=1.0)
        storage = mcp2cli.RecordTokenStorage(_store(), None)
        anyio.run(storage.set_tokens, _tokens(expires_in=None))

        assert storage.expires_at is None
        assert _store().load().expires_at is None

    def test_memory_only_writes_nothing(self, tmp_path):
        import anyio

        storage = mcp2cli.RecordTokenStorage(_store(), None)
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
        storage = mcp2cli.RecordTokenStorage(store, None)
        storage.clear_grant()

        record = store.load()
        assert (record.client, record.tokens, record.expires_at) == (None, None, None)
        assert anyio.run(storage.get_tokens) is None
        assert anyio.run(storage.get_client_info) is None

    def test_reload_reads_what_another_process_saved(self):
        import anyio

        storage = mcp2cli.RecordTokenStorage(_store(), None)
        assert anyio.run(storage.get_tokens) is None
        _seed(tokens=_tokens(access_token="from-elsewhere"))

        storage.reload()
        assert anyio.run(storage.get_tokens).access_token == "from-elsewhere"

    def test_static_client_replaced_by_set_static_client(self):
        import anyio

        storage = mcp2cli.RecordTokenStorage(_store(), _static_client("first"))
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
            "_CallbackServer",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("bind")),
        )
        mcp2cli.build_oauth_provider(URL, client_id="AgentGateway")
        mcp2cli.build_oauth_provider(URL)
        mcp2cli.build_oauth_provider(URL, manual_callback=True)
        mcp2cli.build_oauth_provider(URL, redirect_uri="http://localhost:19876/callback")
        mcp2cli.build_oauth_provider(URL, client_id="id", client_secret="secret")
        assert calls == []
        assert not (tmp_path / "auth").exists()

    def test_two_builds_keep_registered_client(self):
        """The old code deleted the client when a second, concurrent build
        found the first one's callback port busy."""
        store = _seed(client_id="dcr-id", client=_registered_client(), tokens=_tokens())

        first = mcp2cli.build_oauth_provider(URL)
        second = mcp2cli.build_oauth_provider(URL)

        assert store.load().client is not None
        assert _redirect_uris(first) == _redirect_uris(second) == [REGISTERED_URI]


class TestCallbackServerClass:
    def test_reuses_address_only_off_windows(self):
        expected = sys.platform != "win32"
        assert mcp2cli._CallbackServer.allow_reuse_address is expected
        assert mcp2cli._CallbackServerIPv6.allow_reuse_address is expected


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

        provider = self._prepare(mcp2cli.build_oauth_provider(URL))
        try:
            assert _redirect_uris(provider) == [registered]
            assert provider._listener.server_address[1] == port
            assert store.load().client is not None
        finally:
            provider._close_listener()

    def test_registered_port_busy_reregisters(self):
        import socket

        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        taken = blocker.getsockname()[1]
        registered = f"http://127.0.0.1:{taken}/callback"
        store = _seed(
            client_id="dcr-id",
            client=_registered_client(redirect_uri=registered),
            tokens=_tokens(),
        )
        try:
            provider = mcp2cli.build_oauth_provider(URL)
            _initialize(provider)
            assert provider.context.client_info is not None
            self._prepare(provider)
        finally:
            blocker.close()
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

    def test_fresh_port_when_nothing_registered(self):
        provider = self._prepare(mcp2cli.build_oauth_provider(URL))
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
            mcp2cli.build_oauth_provider(URL, redirect_uri=explicit)
        )
        try:
            assert _redirect_uris(provider) == [explicit]
            assert provider._listener.server_address[1] == port
        finally:
            provider._close_listener()

    def test_manual_callback_binds_nothing(self, monkeypatch):
        monkeypatch.setattr(mcp2cli, "_CallbackServer", _no_http_server)
        monkeypatch.setattr(mcp2cli, "_find_free_port", lambda: 45678)

        provider = self._prepare(
            mcp2cli.build_oauth_provider(URL, manual_callback=True)
        )
        assert _redirect_uris(provider) == ["http://127.0.0.1:45678/callback"]
        assert provider._listener is None

    def test_manual_callback_keeps_registered_uri(self, monkeypatch):
        monkeypatch.setattr(mcp2cli, "_CallbackServer", _no_http_server)
        _seed(client_id="dcr-id", client=_registered_client())

        provider = self._prepare(
            mcp2cli.build_oauth_provider(URL, manual_callback=True)
        )
        assert _redirect_uris(provider) == [REGISTERED_URI]

    def test_static_public_client_gets_final_redirect_uri(self):
        import anyio

        provider = self._prepare(
            mcp2cli.build_oauth_provider(URL, client_id="pre-configured-id")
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
            mcp2cli.build_oauth_provider(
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
        provider = mcp2cli.build_oauth_provider(URL)

        _initialize(provider)

        assert provider.context.token_expiry_time is not None
        assert provider.context.token_expiry_time < time.time()
        assert not provider.context.is_token_valid()

    def test_initialize_without_expiry_leaves_expiry_unset(self):
        """Tokens issued without expires_in are used as valid."""
        _seed(tokens=_tokens(expires_in=None), expires_at=None)
        provider = mcp2cli.build_oauth_provider(URL)

        _initialize(provider)

        assert provider.context.current_tokens is not None
        assert provider.context.token_expiry_time is None

    def test_initialize_ignores_tokens_of_another_client(self):
        _seed(client_id="old", tokens=_tokens(), expires_at=time.time() + 600)
        provider = mcp2cli.build_oauth_provider(URL, client_id="new")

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
        provider = mcp2cli.build_oauth_provider(URL)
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
        provider = mcp2cli.build_oauth_provider(URL)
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
        provider = mcp2cli.build_oauth_provider(URL)
        response = _token_endpoint_response(401)

        async def _drive():
            await provider._initialize()
            return await provider._handle_refresh_response(response)

        assert anyio.run(_drive) is False
        assert provider.context.client_info is None
        assert store.load().client is None

    def test_refresh_preserves_refresh_token_when_omitted(self):
        """Issue #58: a successful refresh whose response omits refresh_token
        must carry the previously stored refresh token forward (RFC 6749
        §5.1) and re-persist it, so subsequent refreshes still work."""
        import anyio

        store = _seed(
            client_id="dcr-id",
            client=_registered_client(),
            tokens=_tokens(access_token="old-access", refresh_token="keep-me"),
        )
        provider = mcp2cli.build_oauth_provider(URL)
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

    def test_refresh_uses_new_refresh_token_when_present(self):
        """When the server DOES issue a new refresh token, it replaces the
        old one (the old token must be discarded per RFC 6749 §5.1)."""
        import anyio

        store = _seed(
            client_id="dcr-id",
            client=_registered_client(),
            tokens=_tokens(access_token="old-access", refresh_token="old-refresh"),
        )
        provider = mcp2cli.build_oauth_provider(URL)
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

    def test_listener_closed_when_flow_ends_without_login(self):
        """A 403 that is not a scope step-up starts no login; the listener
        prepared for it must not outlive the flow."""
        import anyio

        httpx = _sdk_httpx()
        provider = mcp2cli.build_oauth_provider(URL)
        prepared = []
        original = provider._prepare_login

        async def _spy():
            await original()
            prepared.append(provider._listener)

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
        assert len(prepared) == 1
        assert prepared[0] is not None
        assert provider._listener is None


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
        provider = mcp2cli.build_oauth_provider(
            URL, client_id="my-id", client_secret="my-secret"
        )

        _initialize(provider)

        assert provider.context.current_tokens.access_token == "stale"
        assert provider.context.token_expiry_time is not None
        assert provider.context.token_expiry_time < time.time()
        assert not provider.context.is_token_valid()

    def test_tokens_saved_without_the_secret(self):
        import anyio

        provider = mcp2cli.build_oauth_provider(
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
        provider = mcp2cli.build_oauth_provider(
            URL,
            client_id="my-id",
            client_secret="my-secret",
            scope="read write",
        )
        from mcp.client.auth.extensions.client_credentials import ClientCredentialsOAuthProvider

        assert isinstance(provider, ClientCredentialsOAuthProvider)
        assert isinstance(provider.context.storage, mcp2cli.RecordTokenStorage)

    def test_auth_code_returns_provider(self):
        provider = mcp2cli.build_oauth_provider(URL, scope="read")
        from mcp.client.auth.oauth2 import OAuthClientProvider

        assert isinstance(provider, OAuthClientProvider)
        assert isinstance(provider.context.storage, mcp2cli.RecordTokenStorage)

    def test_auth_code_uses_custom_redirect_uri(self):
        """When redirect_uri is given the provider uses it verbatim."""
        from mcp.client.auth.oauth2 import OAuthClientProvider

        custom_uri = "http://localhost:19876/oauth/callback"
        provider = mcp2cli.build_oauth_provider(URL, redirect_uri=custom_uri)
        assert isinstance(provider, OAuthClientProvider)
        assert _redirect_uris(provider) == [custom_uri]

    def test_redirect_uri_https_rejected(self):
        with pytest.raises(SystemExit):
            mcp2cli.build_oauth_provider(URL, redirect_uri="https://localhost:3334/callback")

    def test_redirect_uri_no_port_rejected(self):
        with pytest.raises(SystemExit):
            mcp2cli.build_oauth_provider(URL, redirect_uri="http://localhost/callback")

    def test_redirect_uri_non_loopback_rejected(self):
        with pytest.raises(SystemExit):
            mcp2cli.build_oauth_provider(URL, redirect_uri="http://example.com:3334/callback")

    def test_redirect_uri_ipv6_loopback_accepted(self):
        """::1 (IPv6 loopback) should be accepted as a valid redirect host."""
        from mcp.client.auth.oauth2 import OAuthClientProvider

        provider = mcp2cli.build_oauth_provider(URL, redirect_uri="http://[::1]:19878/callback")
        assert isinstance(provider, OAuthClientProvider)

    def test_placeholder_redirect_when_nothing_registered(self):
        """The real port is chosen only when a login starts."""
        provider = mcp2cli.build_oauth_provider(URL)
        assert _redirect_uris(provider) == ["http://127.0.0.1/callback"]

    def test_registered_redirect_used_at_build(self):
        """Issue #54: the registered redirect URI, port included, is kept."""
        _seed(client_id="dcr-id", client=_registered_client())
        provider = mcp2cli.build_oauth_provider(URL)
        assert _redirect_uris(provider) == [REGISTERED_URI]

    def test_explicit_redirect_uri_not_affected_by_registered(self):
        _seed(client_id="dcr-id", client=_registered_client())
        provider = mcp2cli.build_oauth_provider(
            URL, redirect_uri="http://localhost:19890/callback"
        )
        assert _redirect_uris(provider) == ["http://localhost:19890/callback"]

    def test_client_id_only_is_a_static_public_client(self):
        """client_id without client_secret skips DCR, and is never written."""
        import anyio

        provider = mcp2cli.build_oauth_provider(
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

        provider = mcp2cli.build_oauth_provider(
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

        provider = mcp2cli.build_oauth_provider(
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

        provider = mcp2cli.build_oauth_provider(
            URL, client_id="my-id", client_secret="my-secret", flow="auto"
        )
        assert isinstance(provider, ClientCredentialsOAuthProvider)

    def test_flow_client_credentials_explicit(self):
        """flow='client_credentials' explicit returns client credentials provider."""
        from mcp.client.auth.extensions.client_credentials import ClientCredentialsOAuthProvider

        provider = mcp2cli.build_oauth_provider(
            URL, client_id="my-id", client_secret="my-secret", flow="client_credentials"
        )
        assert isinstance(provider, ClientCredentialsOAuthProvider)

    def test_find_free_port(self):
        port = mcp2cli._find_free_port()
        assert isinstance(port, int)
        assert 1024 <= port <= 65535


class TestOAuthCLIValidation:
    """Tests for OAuth CLI argument validation."""

    def _run(self, *args) -> subprocess.CompletedProcess:
        cmd = [sys.executable, "-m", "mcp2cli", *args]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10)

    def test_client_id_without_secret_accepted(self):
        """--oauth-client-id alone is valid (pre-configured client, no DCR)."""
        r = self._run("--mcp", "https://example.com/mcp", "--oauth-client-id", "my-id", "--list")
        # Flag combination itself must not produce a validation error
        assert "--oauth-client-secret" not in r.stderr

    def test_client_secret_without_id_errors(self):
        r = self._run("--mcp", "https://example.com/mcp", "--oauth-client-secret", "secret", "--list")
        assert r.returncode != 0
        assert "--oauth-client-id" in r.stderr

    def test_oauth_with_stdio_errors(self):
        r = self._run("--mcp-stdio", "echo test", "--oauth", "--list")
        assert r.returncode != 0
        assert "not supported with --mcp-stdio" in r.stderr

    def test_oauth_with_spec_accepted(self):
        """--oauth with --spec should not error on the flag itself (may fail on connection)."""
        r = self._run("--spec", "https://example.com/openapi.json", "--oauth", "--list")
        # Should NOT contain the old MCP-only error
        assert "not supported" not in r.stderr

    def test_oauth_with_graphql_accepted(self):
        """--oauth with --graphql should not error on the flag itself (may fail on connection)."""
        r = self._run("--graphql", "https://example.com/graphql", "--oauth", "--list")
        assert "not supported" not in r.stderr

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

    def test_env_secret_in_client_id(self):
        """--oauth-client-id env:VAR should resolve from environment."""
        env = {**os.environ, "MCP2CLI_TEST_ID": "resolved-id"}
        cmd = [
            sys.executable, "-m", "mcp2cli",
            "--mcp", "https://example.com/mcp",
            "--oauth-client-id", "env:MCP2CLI_TEST_ID",
            "--oauth-client-secret", "literal-secret",
            "--list",
        ]
        # Will fail to connect but should not error on secret resolution
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10, env=env)
        # Should NOT contain "environment variable" error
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
    """Tests for the OAuth callback HTTP handler."""

    def test_callback_captures_code(self):
        import threading
        from http.server import HTTPServer
        from urllib.request import urlopen

        # Reset handler state
        mcp2cli._CallbackHandler.auth_code = None
        mcp2cli._CallbackHandler.state = None
        mcp2cli._CallbackHandler.error = None
        mcp2cli._CallbackHandler.done = threading.Event()

        port = mcp2cli._find_free_port()
        server = HTTPServer(("127.0.0.1", port), mcp2cli._CallbackHandler)
        thread = threading.Thread(target=server.handle_request, daemon=True)
        thread.start()

        urlopen(f"http://127.0.0.1:{port}/callback?code=test-code&state=test-state")
        mcp2cli._CallbackHandler.done.wait(timeout=5)
        server.server_close()

        assert mcp2cli._CallbackHandler.auth_code == "test-code"
        assert mcp2cli._CallbackHandler.state == "test-state"

    def test_callback_captures_error(self):
        import threading
        from http.server import HTTPServer
        from urllib.request import urlopen

        mcp2cli._CallbackHandler.auth_code = None
        mcp2cli._CallbackHandler.state = None
        mcp2cli._CallbackHandler.error = None
        mcp2cli._CallbackHandler.done = threading.Event()

        port = mcp2cli._find_free_port()
        server = HTTPServer(("127.0.0.1", port), mcp2cli._CallbackHandler)
        thread = threading.Thread(target=server.handle_request, daemon=True)
        thread.start()

        urlopen(f"http://127.0.0.1:{port}/callback?error=access_denied")
        mcp2cli._CallbackHandler.done.wait(timeout=5)
        server.server_close()

        assert mcp2cli._CallbackHandler.error == "access_denied"
        assert mcp2cli._CallbackHandler.auth_code is None


class TestLocalListenerCallbackResult:
    """The default flow's callback_handler, driven by a real redirect request.

    ``_prepare_login`` binds the loopback listener; the handler serves one
    request and turns it into whatever the installed SDK expects. These tests
    issue the redirect over HTTP the way a browser would, so the whole path --
    handler, class state, result construction -- is exercised.
    """

    @staticmethod
    def _drive(provider, query):
        """GET ``query`` against the provider's listener; return its result."""
        import threading
        from urllib.parse import urlparse
        from urllib.request import urlopen

        import anyio

        anyio.run(provider._prepare_login)
        redirect_uri = str(provider.context.client_metadata.redirect_uris[0])
        port = urlparse(redirect_uri).port
        # The socket is already listening (HTTPServer binds in its
        # constructor), so this request queues until handle_request accepts it.
        redirect = threading.Thread(
            target=lambda: urlopen(
                f"http://127.0.0.1:{port}/callback?{query}", timeout=5
            ).read(),
            daemon=True,
        )
        redirect.start()
        try:
            return anyio.run(provider.context.callback_handler)
        finally:
            redirect.join(timeout=5)

    def test_redirect_with_iss_is_forwarded(self):
        """RFC 9207: an issuer that reaches the listener must reach the SDK, or
        the flow dies with 'Authorization response missing iss parameter'."""
        provider = mcp2cli.build_oauth_provider(URL)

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
        provider = mcp2cli.build_oauth_provider(URL)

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

        monkeypatch.setattr(mcp2cli, "_CallbackServer", _no_http_server)
        from mcp.client.auth.oauth2 import OAuthClientProvider

        provider = mcp2cli.build_oauth_provider(URL, manual_callback=True)
        assert isinstance(provider, OAuthClientProvider)
        anyio.run(provider._prepare_login)

    def test_default_flow_binds_a_server_only_when_login_starts(self, monkeypatch):
        import anyio

        original = mcp2cli._CallbackServer
        servers = []

        def _spy(addr, handler):
            server = original(addr, handler)
            servers.append(server)
            return server

        monkeypatch.setattr(mcp2cli, "_CallbackServer", _spy)
        try:
            provider = mcp2cli.build_oauth_provider(URL)
            assert servers == []
            anyio.run(provider._prepare_login)
            assert len(servers) == 1
        finally:
            for server in servers:
                server.server_close()

    def test_manual_callback_handler_reads_stdin(self, monkeypatch):
        import anyio

        provider = mcp2cli.build_oauth_provider(URL, manual_callback=True)
        monkeypatch.setattr(
            sys, "stdin", io.StringIO("http://127.0.0.1:1/callback?code=zz&state=yy\n")
        )
        assert _code_state(anyio.run(provider.context.callback_handler)) == ("zz", "yy")

    def test_manual_callback_handler_forwards_iss(self, monkeypatch):
        """Servers that send iss (RFC 9207) fail the token exchange unless the
        handler forwards it to the SDK."""
        import anyio

        provider = mcp2cli.build_oauth_provider(URL, manual_callback=True)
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
        provider = mcp2cli.build_oauth_provider(URL, manual_callback=True)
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


class TestManualCallbackEndToEnd:
    """The pasted URL must actually complete the PKCE exchange (issue #71)."""

    def test_pasted_callback_completes_token_exchange(self, monkeypatch):
        import anyio

        httpx = _sdk_httpx()
        # The redirect URI is settled at the 401, before registration.
        monkeypatch.setattr(mcp2cli, "_find_free_port", lambda: 45679)

        provider = mcp2cli.build_oauth_provider(
            "https://as.example.com/mcp", manual_callback=True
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
                    "token_endpoint": "https://as.example.com/token",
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
            elif path == "/token":
                form = httpx.QueryParams(request.content.decode())
                token_forms.append(form)
                payload = {
                    "access_token": "TOKEN-OK",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                }
            else:
                payload = {"ok": True}
            return httpx.Response(200, json=payload, request=request)

        async def drive():
            request = httpx.Request("GET", "https://as.example.com/mcp")
            flow = provider.async_auth_flow(request)
            outbound = await flow.__anext__()
            while True:
                try:
                    outbound = await flow.asend(respond(outbound))
                except StopAsyncIteration:
                    return outbound

        final = anyio.run(drive)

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
