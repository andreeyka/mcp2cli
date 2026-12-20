"""OAuth credential storage: one atomic record per server, plus a login lock."""

from __future__ import annotations

import hashlib
import os
from enum import Enum
from pathlib import Path
from typing import Literal, NewType

import filelock
from mcp.shared.auth import (
    OAuthClientInformationFull,
    OAuthMetadata,
    OAuthToken,
    ProtectedResourceMetadata,
)
from pydantic import BaseModel

from mcp2cli.fsutil import atomic_write_text, make_private_dir

AUTH_DIR = (
    Path(os.environ["MCP2CLI_AUTH_DIR"])
    if os.environ.get("MCP2CLI_AUTH_DIR")
    else Path.home() / ".local" / "state" / "mcp2cli" / "auth"
)

ServerKey = NewType("ServerKey", str)
GrantType = Literal["authorization_code", "client_credentials"]


def server_key_for(server_url: str) -> ServerKey:
    return ServerKey(hashlib.sha256(server_url.encode()).hexdigest()[:16])


class AuthFailure(str, Enum):
    exit_code: int

    def __new__(cls, value: str, exit_code: int) -> AuthFailure:
        member = str.__new__(cls, value)
        member._value_ = value
        member.exit_code = exit_code
        return member

    LOGIN_REQUIRED = ("login_required", 3)
    STORE_NOT_WRITABLE = ("store_not_writable", 4)
    # Transient token-endpoint failure: the stored credentials may still be good.
    REFRESH_UNAVAILABLE = ("refresh_unavailable", 5)
    # --auth-login ran but stored no usable login; running it again would not help.
    LOGIN_NOT_COMPLETED = ("login_not_completed", 1)


class AuthError(Exception):
    def __init__(self, failure: AuthFailure, message: str) -> None:
        super().__init__(message)
        self.failure = failure
        self.message = message


class LockBusy(Exception):
    """Another process kept the record's lock for the whole wait."""

    def __init__(self, server_url: str) -> None:
        super().__init__(f"the credential lock for {server_url} is busy")
        self.server_url = server_url


class TokenState(str, Enum):
    VALID = "valid"
    REFRESHABLE = "refreshable"
    ABSENT = "absent"


class OAuthDiscovery(BaseModel):
    auth_server_url: str | None = None
    oauth_metadata: OAuthMetadata | None = None
    protected_resource_metadata: ProtectedResourceMetadata | None = None


class AuthRecord(BaseModel):
    discovery: OAuthDiscovery | None = None
    schema_version: Literal[1] = 1
    server_url: str
    client_id: str | None = None  # client the tokens were issued to
    # Grant the tokens came from. One client id may serve both a user login
    # and a machine grant; neither may use the other's token. None in records
    # written before this field, which either grant may still use.
    grant_type: GrantType | None = None
    client: OAuthClientInformationFull | None = None  # only a dynamically registered client
    tokens: OAuthToken | None = None
    expires_at: float | None = None

    def tokens_for(
        self, client_id: str | None, *, grant_type: GrantType
    ) -> OAuthToken | None:
        if client_id != self.client_id:
            return None
        if self.grant_type is not None and self.grant_type != grant_type:
            return None
        return self.tokens

    def token_state(
        self, client_id: str | None, now: float, *, grant_type: GrantType
    ) -> TokenState:
        tokens = self.tokens_for(client_id, grant_type=grant_type)
        if tokens is None:
            return TokenState.ABSENT
        if self.expires_at is None or now < self.expires_at:
            return TokenState.VALID
        if tokens.refresh_token and self.discovery is not None:
            return TokenState.REFRESHABLE
        return TokenState.ABSENT


class AuthStore:
    def __init__(self, server_url: str, *, directory: Path | None = None) -> None:
        self.server_url = server_url
        self.key = server_key_for(server_url)
        self.directory = AUTH_DIR if directory is None else directory
        self.record_path = self.directory / f"{self.key}.json"
        self.lock_path = self.directory / f"{self.key}.lock"
        # Not thread-local: the async flow acquires in a worker thread and
        # releases on the event loop thread.
        self._lock = filelock.FileLock(
            str(self.lock_path), mode=0o600, thread_local=False
        )

    @property
    def holds_lock(self) -> bool:
        return self._lock.is_locked

    def _ensure_directory(self) -> None:
        # Respect an existing read-only directory, including MCP2CLI_AUTH_DIR.
        if not self.directory.is_dir():
            make_private_dir(self.directory)

    def load(self) -> AuthRecord | None:
        try:
            return AuthRecord.model_validate_json(
                self.record_path.read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            return None

    def save(self, record: AuthRecord) -> None:
        self._ensure_directory()
        atomic_write_text(self.record_path, record.model_dump_json())

    def delete(self) -> None:
        self.record_path.unlink(missing_ok=True)

    def is_writable(self) -> bool:
        try:
            self._ensure_directory()
            # Saving creates a temp file in the directory, so the directory
            # itself must be writable even when an old lock file already exists.
            if not os.access(self.directory, os.W_OK | os.X_OK):
                return False
            with open(self.lock_path, "a", encoding="utf-8"):
                pass
        except OSError:
            return False
        return True

    def acquire(self, timeout: float) -> None:
        """Take the record's lock; raise :class:`LockBusy` after *timeout*
        seconds, or ``OSError`` when the directory or lock file is unwritable."""
        if self.holds_lock:
            return
        self._ensure_directory()
        try:
            self._lock.acquire(timeout=timeout)
        except filelock.Timeout:
            raise LockBusy(self.server_url) from None

    def release(self) -> None:
        if self.holds_lock:
            self._lock.release()
