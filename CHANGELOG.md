# Changelog

Notable changes to this SDK. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
semver v0.x (ADR-009) — minors may break, never silently: every break
carries an entry here and a [COMPATIBILITY.md](COMPATIBILITY.md) update in
the same PR.

## [Unreleased]

## [v0.2.0]

Listing-management release paired with gateway `v0.2.0` (breaking v0 minor:
see [COMPATIBILITY.md](COMPATIBILITY.md)).

### Added

- `wire` — listing mode/billing/owner DTOs (`CreateListingRequest` and
  `CreateListingResponse` carry `mode`, `billing`, `period`, and nullable
  `quota`), the six-field pointer-only `UpdateListingRequest`
  (`description`, `endpoint_url`, `price`, `mode`, `quota`, `state`), the
  owner shapes `OwnerListing`, `GetMyListingsResponse`, and
  `UpdateListingResponse`, and the `GW-PAY-008`/`GW-HOOK-010` conflict codes.
- `listings` — mode-aware `Create` (sends `mode` explicitly) plus owner
  listing routes `Get`, `ListMine`, and `Update` over the expanded 22-row
  route table.
- `webhooks` — mode-aware `Invoke` returning a 202 async branch or 200 sync
  branch (with verbatim `X-Quota-Remaining`); `Enqueue` becomes an async-only
  compatibility alias returning `ErrSyncListing` on the sync branch; `Sync`
  is deprecated ahead of its gateway v0.3.0 removal (async listings deny with
  409 `GW-HOOK-010`).
- `verify` — delivery-token `mode` claim validation: a `ks-delivery+jwt`
  carrying a mode claim must name `sync` or `async`, a non-string claim is
  denied, and a delivery without the claim remains accepted.
- `gatewaytest`, conformance, and docs — fakes for the expanded route table,
  new `invoke-async`/`invoke-sync` positive and `mode-mismatch` negative
  conformance cases, the idempotency replay probe moved to
  `POST /v1/webhooks` and requiring 202 with a non-empty `webhook_id` on the
  first probe, refreshed golden mirror, and the v0.2.0 compatibility/status
  documentation.

## [v0.1.1] - 2026-11-09

### Added

- `envelope` — Bound Envelope helpers: `SealBound` seals the wrapper
  `{v, from, to, service, iat, nonce, data}` inside the compact JWE and
  `OpenBound` checks `v` (unknown rejected), `from`/`to`/`service`
  binding, `iat` freshness (default 5 min, recipient-configurable up to
  a 15 min cap; >60 s in the future always rejected) and nonce dedupe
  via `wire.ReplayCache` (≥128-bit base64url sender value, non-empty
  ≤ 64 chars, repeated `(from, nonce)` rejected, retained window + 60 s)
  — fail closed with nil data, never a partial accept; ships an
  SDK-owned decrypt fixture (SDKP-001, ADR-013).
- `envelope` — recipient `use:enc` key discovery: a selection helper
  returns the party JWKS's single active `use:enc` key and a cached
  per-party `EncKeyResolver` refetches once on seal/open failure
  (rotation-safe, never a tight loop); zero or multiple `use:enc` keys
  or a resolver failure fails closed (SDKP-002, ADR-016).
- `verify` — delivery claims expose `service` and `listing_id` from
  every `ks-delivery+jwt`, and the callback middleware puts both on the
  request context; a delivery without `service` still verifies
  (additive), while a Bound-Envelope wrapper `service` contradicting
  the signed claim is denied by `OpenBound` (SDKP-003).
- `wire` — `CreatePaymentRequest` gains `success_return_url` and
  `cancel_return_url` (`omitempty`), matching GWP-001; validation stays
  the gateway's (SDKP-004).
- `wire` — typed settlement and delivery payloads: `SettlementNotification`
  (`payment_id`, `external_id`, `status` `PAID`/`EXPIRED`/`CANCELED`,
  `payment_session_id`, `amount`, `currency`, `occurred_at`,
  `access_token_url`); `ParseExternalID` → `(party, domain, opaque)`
  (three parts, no `:` in any part, malformed rejected); the typed
  delivery body `{envelope, result_ticket}` plus the sync-reply content
  type `application/jose`; the async result body reuses the existing
  `wire.WebhookResultRequest` — no duplicate type (SDKP-005).
- `auth`, `envelope` — genkey-format key parsing helpers: Ed25519
  standard (padded) base64 as a 32-byte seed or 64-byte key and X25519
  standard base64 32 bytes, deriving the public key, RFC 7638 `kid` and
  the `use:enc` JWK; malformed/truncated inputs fail closed and error
  strings never include key material (SDKP-006, ADR-015).
- `listings` — `List` filters `name`, `provider_party_id` and
  `invocation` matching GWP-005, plus `FindByName(providerPartyID,
  name)` that errors unless exactly one active row matches — 0 or >1
  matches never guess a row (SDKP-007, GWP-005).
- `client.Request.Query` — the new `url.Values` field is sent on every
  attempt,
  encoded on the request path and byte-identical across retries; the
  query rides unsigned (`ks-party` covers `body_sha256` only) and a nil
  `Query` sends no query string (SDKP-007).
- `wire` — one shared `ReplayCache` interface used by both `client` and
  `verify` (type aliases, one consumer adapter type instead of two);
  README states the released version and the PRD/`go.mod` Go 1.27 item
  is already true (SDKP-008).
- `cmd/conformance` — configurable party health URL: a
  `-party-health-url` flag and a `CONFORMANCE_PARTY_HEALTH_URL` env var
  populate `Config.PartyHealthURL`; the flag overrides the env var and
  unset keeps the default `http://127.0.0.1:8080/health` (additive,
  non-breaking) (SDKP-009).

## [v0.1.0] - 2026-10-28

First release: the complete PRD (PROPOSAL.md) surface. Released under the
ADR-009 gate — green CI, green offline e2e, and green conformance against a
development-mode throwaway gateway (see [COMPATIBILITY.md](COMPATIBILITY.md)).
The `v0.1.0` tag is applied only to a `master` commit where CI — `quality`,
`e2e-offline`, and `e2e-gateway` conformance — is green; tagging is a manual
maintainer step, never automated (SDK-CONF-003).

### Added

- `client` — one `Client` with functional options (`WithBaseURL`,
  `WithSigner`, `WithHTTPClient`, `WithInsecureTransport`, `WithReplayCache`,
  `WithLogger`, `WithRetry`); idempotency keys stable across retries of one
  logical create; non-2xx responses surfaced as `*wire.Error` from the
  `{error: {code, message, request_id}}` envelope; zero-option construction
  fails (SDK-CLIENT-001…C01).
- `auth` — `ks-party+jwt` request signing, Ed25519 default and ES256 opt-in;
  RFC 7638 thumbprint kids; enrollment proof of possession with PoP
  `body_sha256` over the exact POST bytes; a fresh `jti` per attempt;
  byte-exact golden-vector reproduction (SDK-AUTH-001…C01).
- `wire` — DTOs for every contract body with byte-exact JSON tags, the six
  Token Kinds, purposes, capability names, the route table, and the `GW-*`
  error-code catalog with retry classification (ADR-011: new `Idempotency-Key`
  only after a terminal 402).
- `gateway`, `parties`, `identities`, `approvals`, `listings`, `payments`,
  `webhooks` — one typed method per §9.6 party-facing route; admin routes
  deliberately excluded (PRD §5).
- `verify` — gateway-JWKS verifier with TTL cache, kid-only key selection and
  one rate-limited refetch per unknown kid; per-kind checks for all six token
  kinds (exact `typ`, `iss`, `aud`, `exp` with 60 s skew, `body_sha256`);
  callback middleware with single-buffer reads and `webhook_id` dedupe; the
  six Recipient Verification Rules (`Ticket`); pluggable `ReplayCache` with
  an in-memory default (SDK-VERIFY-001…C01).
- `identity` — email/phone normalization and gateway `hashfmt`
  `HMAC-SHA256` hashes with the `N/A` marker, format validation, and the
  shared fixture vectors the backend adapter mirrors (SDK-ID-001…C01).
- `envelope` — compact JWE `Seal`/`Open` (`ECDH-ES` + `A256GCM` over X25519,
  fresh ephemeral per message, SP 800-56A Concat KDF) with recipient
  `use:enc` key discovery and RFC-pinned key-agreement vectors
  (SDK-ENV-001…C01).
- `gatewaytest` — the offline test kit: golden-vector loaders with
  `MANIFEST.json` verification (ADR-004), fake JWKS and gateway servers,
  a token minter, a deterministic `ReplayCache`, canned handlers for every
  §9.6 route with idempotency and scripted-sequence support, and opt-in
  admin fakes (SDK-TEST-001).
- `internal/integration` — offline end-to-end flows (enroll → signed calls →
  approval → direct exchange → callback) proven zero-network by
  construction, plus the README-recipe mirror test (SDK-TEST-002,
  SDK-README-001).
- `internal/adminboot`, `internal/conformance`, `cmd/conformance` — the
  conformance runner: QC-chain positive flows, the SDK-CONF-002 negative
  cases, exit codes 0/1/2 with the failing case named, and a build-info
  version (SDK-CONF-001…003, SDK-CONF-C01). The runner shipped in this
  release reports version `v0.1.0`, versioned with the module and matching
  this SDK tag (SDK-CONF-003).
- `testdata/golden` — contract vectors mirrored from the gateway with a
  hash manifest; `mise run qc --mirror-check` is the local drift check
  (ADR-004).
- Repo — ADRs 001–012, phase task files, tested README recipes,
  CONTRIBUTING/SECURITY/CHANGELOG/COMPATIBILITY, and a CI DCO check.

[Unreleased]: https://github.com/konsulin-care/gateway-sdk-go/compare/v0.2.0...HEAD
[v0.2.0]: https://github.com/konsulin-care/gateway-sdk-go/releases/tag/v0.2.0
[v0.1.1]: https://github.com/konsulin-care/gateway-sdk-go/releases/tag/v0.1.1
[v0.1.0]: https://github.com/konsulin-care/gateway-sdk-go/releases/tag/v0.1.0
