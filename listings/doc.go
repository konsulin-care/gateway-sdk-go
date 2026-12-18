// Package listings covers the marketplace listing routes: Create
// (POST /v1/listings, capability listing:enlist; mode-aware — Mode is
// "sync" or "async", required for invocation=webhook and rejected for
// commodity), List (GET /v1/listings, public), and the owner routes Get
// (GET /v1/listings/{id}, party auth), ListMine (GET
// /v1/listings/mine, party auth, all states), and Update (PATCH
// /v1/listings/{id}, party auth, six-field pointer-only request).
// Owner-read not-found and non-owner callers surface 404 GW-PAY-005.
//
// Allowed imports: standard library, client, auth, wire (PRD §7 dependency
// rules).
//
// Requirement IDs: SDK-API-001, SDK-API-002.
package listings
