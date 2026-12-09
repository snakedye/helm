# Static bearer token for the HTTP API

The wallet API must not be exposed beyond the operator's host without authentication. When authentication lands, it will be a single static bearer token supplied through `HELM_API_TOKEN`: required at startup, at least 32 non-whitespace characters, compared in constant time, and sent as `Authorization: Bearer <token>`. The token is one credential for the whole node, with no rotation, scoping, or per-wallet identity. `GET /health`, `GET /version`, `GET /openapi.json`, and `OPTIONS` preflight stay public. This ADR records the design; the implementation is deferred and is not part of the Stage 1 wallet API.

## Status

proposed — implementation deferred to a later spec

## Considered options

- **No authentication.** Rejected for any non-loopback deployment. The API exposes balances, UTXO sets, transaction planning, and broadcast; on a shared host or LAN that is a wallet-draining surface.
- **Optional token when configured.** Rejected: an unset variable would silently fail open. Authentication must be all-or-nothing.
- **Multiple tokens, per-wallet keys, or rotation.** Deferred. The target is a single-operator node; a key-management subsystem is not justified yet.
- **A short-lived ticket or query parameter for SSE.** Deferred with SSE. Header-only auth is the default; browser `EventSource` clients will need a polyfill or a proxy that injects the header.
- **Hashing the token at rest or storing only a digest.** Rejected for now: the token is an environment secret, not a user password, and the extra machinery does not improve the threat model.

## Consequences

- Every non-public route requires the header once the token lands. Existing scripts, `helm-cli`, `tests/cli.rs`, Docker examples, and `.env.template` must be updated in the same change; this is a hard cutover, not an opt-in.
- `Config` and `ApiConfig` must not derive `Debug`. Their manual implementations redact `api_token` and `secret_key`. Tokens must never appear in request logs, error bodies, or `tracing` output.
- Token comparison must be constant-time (`subtle` or an equivalent), and the token must be validated before the server binds: missing or shorter than 32 non-whitespace characters is a startup error.
- `helm-cli` reads `--api-token` or `HELM_API_TOKEN` and sends the header. The node and CLI versions must be upgraded together.
- Until this lands, the API binds `127.0.0.1` by default. Remote exposure requires an explicit `HELM_API_BIND` override and a reverse proxy that provides authentication and TLS; the node itself does not terminate TLS.
- The token cannot be disabled once implemented without restoring the previous binary. There is no runtime "auth off" switch.
