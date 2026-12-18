// Package webhooks covers the webhook invoke/enqueue/status/result routes:
// Invoke (POST /v1/webhooks, mode-aware 202 async / 200 sync), Enqueue
// (async-only compatibility alias of Invoke; returns ErrSyncListing on a
// sync envelope), Status (GET /v1/webhooks/{id}/status), and Result
// (POST /v1/webhooks/{id}/result, single-use result ticket) per PRD §9.6.
// Sync (POST /v1/webhooks/sync) is deprecated: the route is removed in
// gateway v0.3.0 and answers 409 GW-HOOK-010 on async listings. Inbound
// deliveries are not here — they are covered by verify middleware
// (SDK-VERIFY).
//
// Allowed imports: standard library, client, auth, wire (PRD §7 dependency
// rules).
//
// Requirement IDs: SDK-API-001, SDK-API-002.
package webhooks
