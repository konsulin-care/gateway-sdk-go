# internal/conformance

**Purpose**: the shared conformance cases executed by `cmd/conformance` against
a live gateway. The positive QC chain runs gateway health, admin bootstrap
(login, create party, issue the enrollment token — no capability grants),
enrollment (registers the party key and promotes the party to the konsulin
tier over a fresh admin login), then rotation, JWKS, identities, approvals,
listings (an async and a sync free webhook listing created with `mode` sent
explicitly), payments, webhooks, the mode-aware `invoke-async` and
`invoke-sync` steps, and the result callback. The negative cases follow in
destructive-last order: wrong signing key, replayed enrollment token,
wrong/missing `typ`, `body_sha256` mismatch, expired token, unknown `kid`
after one refetch, idempotency replay, mode mismatch, missing capability
(`capability_denied`, after the `webhook:invoke` revoke), and revoked party
last — the party revoke ends the run. The idempotency replay probes all reuse
one key at `POST /v1/webhooks`; the separate `mode-mismatch` case invokes the
deprecated `Sync` alias at `POST /v1/webhooks/sync` against the async listing
and requires 409 `GW-HOOK-010`.

**Allowed imports** (PRD §7 dependency rules): standard library and public SDK
packages (plus `internal/adminboot` for setup).

**Related requirements**: SDK-CONF-001, SDK-CONF-002, SDK-CONF-003,
SDK-CONF-C01.

**Runner**: `Run` executes the registry, prints one result line per case to
stdout, prints failing case names to stderr, and returns the exit code
(`ExitOK`/`ExitMismatch`/`ExitUsage` — usage errors are detected before any
request). `Version` reports the runner version from the Go build info
(SDK-CONF-003). The operator password comes from `Config.OperatorPass`
(environment only, no flag) and is never printed. The runner threads
`Config.CallbackURL` and `Config.PartyHealthURL` into the case `Env` (the
bootstrap registers them as `endpoints.callbacks` and `endpoints.health`); an
unset `Config.CallbackURL` falls back to the result-callback receiver's own
loopback URL. The receiver binds `Config.CallbackAddr` (empty selects an
ephemeral loopback listener) — in fixed-port CI wiring the receiver takes a
fixed loopback port via `CallbackAddr` while the externally reachable URL is
the runner host's `host.docker.internal` form of that port.

**Files**:
- `registry.go` — ordered case registry (Kind, Case, Env, `Registry()`),
  `QCChainNames` (incl. `invoke-async` and `invoke-sync`), and
  `NegativeNames` (incl. `idempotency-replay` and `mode-mismatch`)
- `positive.go` — QC-chain happy paths (SDK-CONF-001)
- `listings.go` — creates the async and sync free webhook listings with
  explicit `mode`, threading both listing ids/service names into `Env`
- `invoke.go` — `runInvokeAsync` (202 async branch, non-empty webhook id) and
  `runInvokeSync` (200 sync branch, relayed 2xx upstream envelope)
- `negative.go` — SDK-CONF-002 deny cases
- `negative_idempotency.go` — idempotency replay moved to `POST /v1/webhooks`:
  the first probe must answer 202 `{webhook_id}` (non-empty id), same key and
  body replay byte-identically, conflicting body denies 422 `GW-HOOK-008`,
  each probe minting a fresh party token/jti
- `negative_mode.go` — `mode-mismatch`: deprecated `Sync` at
  `POST /v1/webhooks/sync` against the async listing denies 409
  `GW-HOOK-010`
- `callback.go` — plain-HTTP result-callback receiver
- `runner.go` — registry execution, report streams, exit codes (SDK-CONF-C01)
- `config.go` — runner configuration and validation (usage errors)
- `version.go` — runner version from runtime/debug build info (SDK-CONF-003)
- `doc.go` — package doc plus the shared case helpers (client builders, probes)
- `conformance_test.go` — QC-chain registry and import tests, listing create
  mode assertions, and negative-case ordering
- `cases_test.go` — negative-case and callback-receiver tests, including the
  `POST /v1/webhooks` idempotency probe and `mode-mismatch` route assertions
- `invoke_test.go` — `invoke-async`/`invoke-sync` mode, ordering, and error
  branch tests
- `runner_test.go` — runner exit codes, usage errors, password redaction

**Built by**: `docs/tasks/04-integration-and-release.md`.
