# listings

**Purpose**: marketplace listing routes per PRD §9.6 — `Create`
(`POST /v1/listings`, capability `listing:enlist`, `Idempotency-Key`
required), `List` (`GET /v1/listings`, public, no idempotency key), and the
owner routes `Get` (`GET /v1/listings/{id}`, party auth), `ListMine` (`GET
/v1/listings/mine`, party auth, every state), and `Update` (`PATCH
/v1/listings/{id}`, party auth, `Idempotency-Key` required).

`Create` is **mode-aware**: `CreateListingRequest.Mode` is `"sync"` or
`"async"`, required by the gateway for `invocation: webhook` and rejected
for `commodity` listings (the gateway still accepts an omitted mode as async
for v0.1.1 compatibility, while the SDK sends it explicitly when set). The
response DTO carries `listing_id`, `state`, `mode`, `billing`, `period`, and
nullable `quota`.

`List` accepts optional GWP-005 query filters — `ListOption` values
`WithName`, `WithProviderPartyID`, `WithInvocation` (an empty value sets no
query parameter) — and `FindByName` (SDKP-007) resolves the single active
listing by provider + name, failing closed unless exactly one row matches.
`List` response shape: `endpoint_url` is returned only for
`invocation: commodity` listings and **omitted for `invocation: webhook`
rows** (the public read never exposes a provider endpoint); `metering`
(`gateway` | `provider`) is always present, and rows carry `mode`, `billing`,
`period`, and nullable `quota`.

Owner routes: `Get` returns `OwnerListing` (including `provider_party_id`,
`state`, `description`, `invocation`, `price_scope`, `metering`, `mode`,
nullable `billing`/`period`/`quota`, and `pending_deliveries`). `ListMine`
returns `GetMyListingsResponse` — the same `OwnerListing` rows across all
states, optionally narrowed by `MineOption` `WithMineName` (empty sets no
query parameter). `Update` sends `UpdateListingRequest`, a **six-field
pointer-only** patch (`description`, `endpoint_url`, `price`, `mode`,
`quota`, `state`; nil pointers are omitted so only explicitly set fields
are marshalled) and decodes `UpdateListingResponse`, which is the owner view
without `billing`, `period`, `quota`, or `pending_deliveries`. `Get`,
`ListMine`, and `Update` surface an unknown listing or non-owner caller as
the gateway's `404 GW-PAY-005` `*wire.Error`.

**Allowed imports** (PRD §7 dependency rules): standard library, `client`,
`auth`, `wire`.

**Related requirements**: SDK-API-001, SDK-API-002; SDKP-007, GWP-005
(listing filters, `FindByName`).

**Files** (actual):
- `listings.go` — `Client`, `New(cli)`, `Create`, `List(ctx, ...ListOption)`,
  `Get`, `ListMine(ctx, ...MineOption)`, `Update`, and `FindByName` methods
  (context, `*wire.Error`)
- `filter.go` — `ListOption`, `MineOption`, `WithName`,
  `WithProviderPartyID`, `WithInvocation`, `WithMineName`, and
  `Client.FindByName`
- `doc.go` — package doc
- `listings_test.go` — route tests against `gatewaytest` fakes;
  `TestListOmitsEndpointURLForWebhookRows` and
  `TestListDecodesMeteringOnEveryRow` pin the §9.6 route-shape note
- `filter_test.go` — filter query params and `FindByName` exactly-one-match
  behavior
- `owner_test.go` — `Get`/`ListMine` party auth, no idempotency key,
  owner DTO decode, `WithMineName`, and `404 GW-PAY-005` propagation
- `update_test.go` — `Update` PATCH party auth with idempotency key, pointer-
  only field marshalling, and gateway error propagation

**Built by**: `docs/tasks/03-client-and-routes.md`; owner routes, mode-aware
`Create`, and update DTOs extended for gateway v0.2.0.
