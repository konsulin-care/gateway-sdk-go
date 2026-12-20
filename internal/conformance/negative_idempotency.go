package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/konsulin-care/gateway-sdk-go/auth"
	"github.com/konsulin-care/gateway-sdk-go/wire"
)

// negativeIdempotencyReplay requires the first POST /v1/webhooks probe
// to answer 202 with a non-empty webhook_id, then one key plus one body
// to replay byte-identically, and a conflicting body to deny 422
// GW-HOOK-008. Every probe mints a fresh party token through
// enqueueProbe, so the three probes also carry distinct jtis and pass a
// gateway enforcing single-use party jti replay.
func negativeIdempotencyReplay(ctx context.Context, env *Env) error {
	const name = "idempotency-replay"
	service := env.listingService()
	first, err := json.Marshal(wire.EnqueueWebhookRequest{
		To: env.PartyID, Service: service, Payload: json.RawMessage(`{"n":1}`),
	})
	if err != nil {
		return named(name, err)
	}
	conflict, err := json.Marshal(wire.EnqueueWebhookRequest{
		To: env.PartyID, Service: service, Payload: json.RawMessage(`{"n":2}`),
	})
	if err != nil {
		return named(name, err)
	}
	idem, err := auth.NewJti()
	if err != nil {
		return named(name, err)
	}
	const path = "/v1/webhooks"
	s1, b1, err := enqueueProbe(ctx, env, path, idem, first)
	if err != nil {
		return named(name, err)
	}
	if s1 != http.StatusAccepted {
		return named(name, fmt.Errorf("first enqueue status %d, want 202", s1))
	}
	if err := requireWebhookID(b1); err != nil {
		return named(name, err)
	}
	s2, b2, err := enqueueProbe(ctx, env, path, idem, first)
	if err != nil {
		return named(name, err)
	}
	if s2 != s1 || !bytes.Equal(b1, b2) {
		return named(name, fmt.Errorf("replay status %d (want %d) or body not byte-identical", s2, s1))
	}
	s3, b3, err := enqueueProbe(ctx, env, path, idem, conflict)
	if err != nil {
		return named(name, err)
	}
	return named(name, expectDeny(s3, b3, http.StatusUnprocessableEntity, "GW-HOOK-008"))
}

// requireWebhookID decodes a 202 enqueue body and requires a non-empty
// webhook_id.
//
// Parameters: body is the bounded first-probe response body.
// Returns: an error naming the missing or undecodable webhook_id, or
// nil when the body carries one.
func requireWebhookID(body []byte) error {
	var res wire.EnqueueWebhookResponse
	if err := json.Unmarshal(body, &res); err != nil {
		return fmt.Errorf("first enqueue body lacks webhook_id: %w", err)
	}
	if res.WebhookID == "" {
		return fmt.Errorf("first enqueue body lacks webhook_id")
	}
	return nil
}

// enqueueProbe issues one enqueue webhook probe with a freshly minted
// party token: each probe carries a fresh jti, so the replay case's
// three probes pass single-use party jti enforcement instead of tripping
// the 401 replay deny on probes two and three.
//
// Parameters: ctx bounds the request; env is the conformance target
// env; path is the enqueue route path; idem is the shared idempotency
// key; body is the marshalled enqueue request.
// Returns: the response status, the bounded response body, and any
// transport failure.
func enqueueProbe(ctx context.Context, env *Env, path, idem string, body []byte) (int, []byte, error) {
	tok, err := partyToken(env, wire.TypParty)
	if err != nil {
		return 0, nil, err
	}
	return probe(ctx, env, http.MethodPost, path, tok, idem, body)
}
