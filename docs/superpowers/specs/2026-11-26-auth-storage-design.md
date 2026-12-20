# OAuth credential storage that survives agents and sandboxes

Date: 2026-11-26. Status: approved and implemented (ported to upstream
3.11.0 in de77523, synced with upstream 3.12.0 in fork PR #3, which
also added `grant_type`, a port of upstream #158).

## Intent

mcp2cli is called by coding agents (Claude Code, Codex) through thin shims
(`mcp-jira`, `mcp-wiki`, ...). Agents call it often, several calls at once,
and sometimes from a sandbox that forbids writes outside the workspace and
forbids listening sockets. Today that produces a steady stream of SSO
browser windows and errors.

A login must survive this: one interactive login per server, then silent
reuse and refresh until the server itself ends the grant.

## What is wrong today

All references are to `src/mcp2cli/__init__.py`. Items 1-4 were reproduced
in an isolated cache directory; 5-9 follow from reading the code.

1. Every invocation binds the OAuth callback port up front (`:1589`). A
   second concurrent invocation for the same server sees the port busy and
   deletes `client.json` (`:1512`). The refresh token is then unusable and
   the next call opens a browser.
2. With `--oauth-client-id`, `client.json` is rewritten on every invocation
   (`:1550`). On a read-only directory every call fails, valid token or not.
3. Because of the up-front bind, a sandbox that denies listening sockets
   fails every call, valid token or not.
4. Token files are created `0644` in `0755` directories.
5. No cross-process lock. With rotating refresh tokens, the loser of two
   concurrent refreshes gets `invalid_grant` and wipes tokens and client
   (`:1444`), including what the winner just saved.
6. A refresh in a write-protected sandbox obtains new tokens, cannot save
   them, and leaves a revoked refresh token on disk.
7. `tokens.json` and `tokens_meta.json` are two plain `write_text` calls; a
   reader can see half a state.
8. When login is needed and nobody can complete it, the call waits 5
   minutes for a callback (`:1601`).
9. `usage.json` is written unguarded after a successful call (`:938`); in
   a sandbox the tool call succeeds and the command still fails.

## Goals

- Concurrent invocations for one server never destroy or invalidate each
  other's state.
- An invocation with a valid access token performs no writes and opens no
  sockets other than the request itself.
- When the user must act, the invocation fails within seconds with one line
  that names the command to run, and a distinct exit code.
- Credentials are readable only by the owner.
- A sandbox needs write access to exactly one small directory for full
  function, and degrades honestly without it.

## Non-goals

- Reading or migrating the old `~/.cache/mcp2cli/oauth/` layout. Decided
  with the user: one re-login per server.
- Session daemons (`--session-*`). They do not use OAuth today (the
  provider is never passed to them) and stay untouched.
- Making OAuth work for OpenAPI and GraphQL requests. Found while
  planning: those modes handed the provider to a synchronous `httpx.Client`,
  which the SDK provider does not support. Upstream fixed this separately
  (#150, in 3.11.0); OpenAPI and GraphQL requests now use the same store,
  lock and `--auth-*` flags (`test_oauth_http_requests_use_sdk_auth`).
- Sandbox network policy. If the sandbox blocks the MCP host, nothing here
  helps.

## Anti-goals

- A background token broker, or any second long-lived process.
- A fix that works only for the shims or that is tied to MCP mode in its
  design. Nothing in the store, the lock or the flags may assume MCP.
- Losing a still-valid refresh token under any failure the client can
  foresee (unwritable store, lost race, transient server error).

## Approaches

**A. File store with a cross-process lock (chosen).** Credentials move to
their own directory, one atomic file per server, refresh and login run
under a lock, a valid token is read-only. No new moving parts; fixes all
nine problems. Cost: for an agent in a write-protected sandbox to refresh
by itself, the sandbox must allow that one directory.

**B. Token broker daemon outside the sandbox.** Needs no sandbox write
access. Rejected: a second process with its own lifecycle, a socket the
sandbox must also allow, a separate Windows implementation, and it solves
only the sandbox-write problem, which A already degrades from honestly.

**C. OS keychain.** No files. Rejected: gives no cross-process lock, so the
concurrency failures remain; unreliable from inside sandboxes; unavailable
on headless Linux.

The user reported the symptom as "constantly an SSO window, or errors",
which matches problems 1, 5 and 2-3. A was recommended and proceeded with
on that basis; approving this document confirms the choice.

## Design

### Where credentials live

A dedicated directory, default `~/.local/state/mcp2cli/auth/`, overridable
with `MCP2CLI_AUTH_DIR`. It is not under `MCP2CLI_CACHE_DIR`: a cache can
be deleted or left read-only without consequence, credentials cannot.
Directory mode `0700`, files `0600`.

### One record per server

One file `<server-key>.json` holds one pydantic model, `AuthRecord`:

- `schema_version`
- `server_url`
- `client`: the registered client (`OAuthClientInformationFull`) when it
  came from dynamic registration, otherwise absent
- `client_id`: the client the tokens were issued to
- `grant_type`: `authorization_code` or `client_credentials`, the grant
  the tokens came from; absent in records written before it was added,
  which either grant may use
- `tokens`: `OAuthToken` or absent
- `expires_at`: absolute expiry of the access token, or absent

The server key stays `sha256(server_url)[:16]`, typed as a `NewType`.
Tokens whose `client_id` or `grant_type` differs from the client and
grant in use are treated as absent. A client id and secret passed on the command line live in memory
only and are never written. A file that fails validation is treated as "no
record" and is overwritten by the next successful login.

Writes go through one atomic writer (temp file in the same directory,
fsync, `os.replace`), shared with the cache writer that `save_cache`
already implements; that logic is extracted, not duplicated.

### Locking

A lock file `<server-key>.lock` beside the record, taken with the
`filelock` library (new dependency; cross-platform, including Windows,
which this project supports).

- A valid access token is used without taking the lock.
- Anything that will change the record (refresh, registration, login)
  takes the lock first, then re-reads the record. If another process
  already produced a valid token, it is adopted and no network call is
  made.
- A definitive refresh rejection (`invalid_client`, `invalid_grant`,
  `unauthorized_client`, or 401 from the token endpoint; unchanged from
  today) clears tokens and a dynamically registered client. Because it
  happens under the lock after a re-read, it can no longer be a lost race.
  Transient failures leave the record untouched, as today.
- Waiting for the lock is bounded. A non-interactive invocation waits a
  short time (builder's call, on the order of 30 seconds) and then fails
  with the "login required" result below; an interactive login may hold
  the lock for its full 5-minute window.

### A 401 on a token that looks valid

The SDK refreshes only when the local expiry has passed; on a 401 it goes
straight to a full authorization. That would turn a revoked or shortened
access token, a skewed clock, or a server that sends no `expires_in` into
"login required" while a good refresh token sits in the record.

So: when a request made with a stored, apparently valid token is answered
401 and the record has a refresh token, the provider makes one refresh
attempt (under the lock, after a re-read, like any other refresh) and
retries the request. Only if that refresh is definitively rejected, or the
retried request is again 401, does it fall through to login. This is done
by re-driving the SDK's flow from the subclass (mark the token expired and
restart the flow once), not by reimplementing the flow.

### Client-credentials flow

Same record, same lock, never interactive. It has nothing that can be
lost, so on an unwritable store it fetches a token and uses it in memory
for that invocation instead of failing. `--auth-login` fetches and stores a
token; `--auth-status` reports it as valid or renewable.

### No side effects on the happy path

- The callback HTTP server is created only when an interactive login
  actually starts, inside the lock. Building the provider binds nothing.
- The callback port is chosen at that moment. A dynamically registered
  client keeps its registered redirect URI when that port is free; if it is
  taken by an unrelated process, the client is re-registered. This happens
  only on the login path and only under the lock, so two mcp2cli processes
  can no longer cause it.
- Nothing is written when the token is valid.

### Unwritable store

Before any refresh the store checks that it can write (lock file and
record). If it cannot, no refresh request is sent, the refresh token stays
valid, and the invocation fails with the "store not writable" result.

### When the user must act

Login is interactive when the invocation was explicitly asked to log in
(`--auth-login`, or the existing `--oauth-manual-callback`), or when both
stdin and stderr are terminals. Otherwise a needed login is not attempted:
no browser, no waiting.

Failures that need the user are domain exceptions carrying a code from a
`StrEnum`, mapped to dedicated exit codes distinct from the generic `1`:

- login required: one line on stderr naming the command to run
- store not writable: one line naming the directory
- refresh temporarily unavailable: the token endpoint failed in a way a
  retry may survive; the record is kept and no login is attempted

The command in the "login required" line is, in order of preference:

1. `$MCP2CLI_COMMAND --auth-login`, when a wrapper has set the
   `MCP2CLI_COMMAND` environment variable to the name it was invoked as
   (the shims will set it to `mcp-jira` and so on). Needed because a
   wrapper may also set things mcp2cli cannot reproduce, such as the CA
   bundle for a TLS-inspecting proxy.
2. the baked tool's own name, for a baked invocation
3. `mcp2cli` with the invocation's source and OAuth flags

Secret values are never printed. `env:` and `file:` references are echoed
as given; a literal `--oauth-client-secret` is replaced by a placeholder.

### Commands

Flags, in the style of the existing `--list`, `--search` and
`--session-*`, so they pass through shims unchanged (`mcp-jira
--auth-login`):

- `--auth-login`: run the interactive login now, regardless of terminals.
- `--auth-status`: report whether the stored token is valid, refreshable,
  or absent. Prints no secrets, makes no network call, exit code reflects
  the state.
- `--auth-logout`: delete the record for this server.

They work with every source kind that accepts `--oauth` (MCP HTTP/SSE,
OpenAPI, GraphQL, baked tools): login is driven by a probe request to the
server URL, not by the source's own request path.

### Cache stays a cache

Everything under `MCP2CLI_CACHE_DIR` except session state becomes
best-effort: failing to create the directory or write a tool list or
`usage.json` never fails an invocation. `usage.json` goes through the
shared atomic writer.

### Removed

`FileTokenStorage`, `tokens_meta.json`, the sidecar-restore helper,
`_get_cached_redirect_uri`, the up-front port logic and the per-call
`client.json` write are deleted, not wrapped. The README's storage path and
OAuth sections are updated, with a note to delete the old
`~/.cache/mcp2cli/oauth/` directory by hand.

## Constraints

- Works with `mcp` SDK 1.26 through 2.x, as today. The SDK provider is
  still subclassed; its storage protocol stays the integration point.
- Windows stays supported.
- Project conventions: fixed value sets are `StrEnum`, records are pydantic
  models, identifiers are `NewType`, no type-check suppressions, no
  compatibility shims.
- The existing fixes for issues #50, #54, #57, #58, #59 and #71 keep their
  behaviour and their tests, re-expressed against the new store.

## Calls made by the author, not by the user

- Default location `~/.local/state/mcp2cli/auth/` and the variable name
  `MCP2CLI_AUTH_DIR`.
- Flags rather than an `auth` subcommand.
- `filelock` as the lock implementation.
- The new store lives in its own module instead of growing `__init__.py`.
- Recording `client_id` in the record and ignoring tokens issued to a
  different client.
- No code that touches the old directory; removal is documented.
- One refresh attempt on a 401 before asking for login.
- `MCP2CLI_COMMAND` so a wrapper can name itself in the login hint.
- Client-credentials flow keeps working in memory on an unwritable store.

## Left to the builder

- Exact exit code numbers and message wording.
- Lock wait durations.
- How the lock is threaded through the SDK's auth flow (the lock must be
  held from the first of "refresh needed" or "authorization redirect
  requested" until the resulting record is saved).
- Module and class names.
- Test structure. Required coverage: two processes refreshing at once
  against a rotating-refresh-token server; concurrent invocations with a
  dynamically registered client; valid token on a read-only store and with
  listening sockets unavailable; expired token on a read-only store;
  login needed without a terminal; file modes; a 401 on an unexpired token
  with a usable refresh token; the login hint with and without
  `MCP2CLI_COMMAND` and with a literal client secret.

## Follow-ups outside this repository

- `~/.local/shims/mcpx`: export `MCP2CLI_COMMAND="mcp-$name"`; fix the
  stale comment about token caching.
- The user's global agent instructions: replace the "run `--search a
  --compact` to log in" advice with `--auth-login`.
- Codex sandbox: allow writes to the auth directory.
