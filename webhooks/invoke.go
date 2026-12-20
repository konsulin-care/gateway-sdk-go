package webhooks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/konsulin-care/gateway-sdk-go/client"
	"github.com/konsulin-care/gateway-sdk-go/wire"
)

// InvokeResult is the mode-aware outcome of POST /v1/webhooks: Mode is
// "async" for a 202 enqueue answer or "sync" for a 200 relayed envelope.
// Sync is non-nil only on the sync branch; QuotaRemaining is the
// verbatim X-Quota-Remaining response header on the sync branch, nil
// when absent or on the async branch.
type InvokeResult struct {
	// Mode is "async" for a 202 response or "sync" for a 200 response.
	Mode string
	// WebhookID is the outbox row id from the decoded envelope.
	WebhookID string
	// Sync is the relayed sync envelope; non-nil only on the sync branch.
	Sync *wire.SyncWebhookResponse
	// QuotaRemaining is the verbatim X-Quota-Remaining header value;
	// nil when the header is absent or on the async branch.
	QuotaRemaining *string
}

// Invoke invokes a webhook listing at POST /v1/webhooks with mode-aware
// response handling: the request is party-signed (AuthParty) and
// carries an Idempotency-Key as an idempotent create. A 202 body
// decodes EnqueueWebhookResponse into Mode "async"; a 200 body decodes
// SyncWebhookResponse into Mode "sync" with a non-nil Sync and the
// verbatim X-Quota-Remaining header (nil when absent). Non-2xx
// responses surface as *wire.Error; any other 2xx status fails closed.
// Parameters: ctx is the call context; req is the invocation to send —
// provider party, listing service name, optional user-scoped hash, and
// the opaque payload relayed verbatim.
// Returns: the decoded InvokeResult, or an error. Never panics.
func (c *Client) Invoke(ctx context.Context, req wire.EnqueueWebhookRequest) (*InvokeResult, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("webhooks: invoke: request JSON: %w", err)
	}
	resp, err := c.cli.Do(ctx, client.Request{
		Method:     http.MethodPost,
		Path:       "/v1/webhooks",
		Body:       body,
		Auth:       wire.AuthParty,
		Idempotent: true,
	})
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusAccepted:
		var out wire.EnqueueWebhookResponse
		if err := client.DecodeInto(resp, &out); err != nil {
			return nil, fmt.Errorf("webhooks: invoke: async decode: %w", err)
		}
		return &InvokeResult{Mode: "async", WebhookID: out.WebhookID}, nil
	case http.StatusOK:
		var sync wire.SyncWebhookResponse
		if err := client.DecodeInto(resp, &sync); err != nil {
			return nil, fmt.Errorf("webhooks: invoke: sync decode: %w", err)
		}
		result := &InvokeResult{Mode: "sync", WebhookID: sync.WebhookID, Sync: &sync}
		if raw := resp.Header.Get("X-Quota-Remaining"); raw != "" {
			result.QuotaRemaining = &raw
		}
		return result, nil
	default:
		return nil, fmt.Errorf("webhooks: invoke: unexpected status %d", resp.StatusCode)
	}
}
