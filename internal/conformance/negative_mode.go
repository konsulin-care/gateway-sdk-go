package conformance

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/konsulin-care/gateway-sdk-go/auth"
	"github.com/konsulin-care/gateway-sdk-go/wire"
)

// negativeModeMismatch invokes the deprecated Sync alias at
// POST /v1/webhooks/sync against the async listing (Env.ListingService):
// the gateway must deny the mode mismatch with 409 GW-HOOK-010, and the
// case fails when the target accepts the inline sync call instead.
func negativeModeMismatch(ctx context.Context, env *Env) error {
	const name = "mode-mismatch"
	payload, err := json.Marshal(wire.SyncWebhookRequest{
		To: env.PartyID, Service: env.listingService(), Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		return named(name, err)
	}
	idem, err := auth.NewJti()
	if err != nil {
		return named(name, err)
	}
	tok, err := partyToken(env, wire.TypParty)
	if err != nil {
		return named(name, err)
	}
	status, body, err := probe(ctx, env, http.MethodPost, "/v1/webhooks/sync", tok, idem, payload)
	if err != nil {
		return named(name, err)
	}
	return named(name, expectDeny(status, body, http.StatusConflict, "GW-HOOK-010"))
}
