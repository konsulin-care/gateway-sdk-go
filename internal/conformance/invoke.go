package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/konsulin-care/gateway-sdk-go/wire"
)

// syncListingService returns the env sync listing's service name for
// synchronous invoke probes, defaulting to the QC-chain sync listing
// name when the env leaves it unset.
//
// Returns: the sync invoke service field.
func (e *Env) syncListingService() string {
	if e != nil && e.SyncListingService != "" {
		return e.SyncListingService
	}
	return conformanceSyncListingName
}

// runInvokeAsync invokes the env async listing through the mode-aware
// webhooks.Invoke route and requires the 202 async branch: Mode must be
// "async" and the decoded outbox WebhookID must be non-empty.
func runInvokeAsync(ctx context.Context, env *Env) error {
	wh, err := webhooksClient(env, "invoke-async")
	if err != nil {
		return err
	}
	res, err := wh.Invoke(ctx, wire.EnqueueWebhookRequest{
		To:      env.PartyID,
		Service: env.listingService(),
		Payload: json.RawMessage(`{"conformance":"invoke-async"}`),
	})
	if err != nil {
		return named("invoke-async: invoke", err)
	}
	if res == nil {
		return errors.New("conformance: invoke-async: invoke returned no result")
	}
	if res.Mode != "async" {
		return fmt.Errorf("conformance: invoke-async: mode %q, want %q", res.Mode, "async")
	}
	if res.WebhookID == "" {
		return errors.New("conformance: invoke-async: invoke returned no webhook id")
	}
	return nil
}

// runInvokeSync invokes the env sync listing through the mode-aware
// webhooks.Invoke route and requires the 200 sync branch: Mode must be
// "sync", the relayed SyncWebhookResponse envelope must be non-nil, and
// its upstream status_code must be a 2xx.
func runInvokeSync(ctx context.Context, env *Env) error {
	wh, err := webhooksClient(env, "invoke-sync")
	if err != nil {
		return err
	}
	res, err := wh.Invoke(ctx, wire.EnqueueWebhookRequest{
		To:      env.PartyID,
		Service: env.syncListingService(),
		Payload: json.RawMessage(`{"conformance":"invoke-sync"}`),
	})
	if err != nil {
		return named("invoke-sync: invoke", err)
	}
	if res == nil {
		return errors.New("conformance: invoke-sync: invoke returned no result")
	}
	if res.Mode != "sync" {
		return fmt.Errorf("conformance: invoke-sync: mode %q, want %q", res.Mode, "sync")
	}
	if res.Sync == nil {
		return errors.New("conformance: invoke-sync: invoke returned no sync envelope")
	}
	if res.Sync.StatusCode < 200 || res.Sync.StatusCode > 299 {
		return fmt.Errorf("conformance: invoke-sync: upstream status_code %d, want 2xx", res.Sync.StatusCode)
	}
	return nil
}
