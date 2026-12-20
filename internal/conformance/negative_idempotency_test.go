package conformance

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/konsulin-care/gateway-sdk-go/gatewaytest"
	"github.com/konsulin-care/gateway-sdk-go/wire"
)

// enqueueBody builds the canned POST /v1/webhooks body a fake answers
// with, so the first-probe tests script an exact response shape.
func enqueueBody(t *testing.T, v any) []byte {
	t.Helper()
	body, err := json.Marshal(v)
	require.NoError(t, err, "marshal scripted enqueue body")
	return body
}

// TestNegativeIdempotencyReplayRequires202 asserts the replay case
// rejects a first enqueue probe that answers 200 with a sync envelope
// instead of the async 202 {webhook_id}.
func TestNegativeIdempotencyReplayRequires202(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	g := gatewaytest.NewGateway()
	t.Cleanup(g.Close)
	env := invokeTestEnv(t, g)
	g.Script(http.MethodPost, webhooksPath, gatewaytest.ScriptStep{
		Status: http.StatusOK,
		Body: enqueueBody(t, wire.SyncWebhookResponse{
			StatusCode:  http.StatusOK,
			Body:        `{"status":"healthy"}`,
			ContentType: "application/json",
			WebhookID:   "01HZYWEBHOOK000000001",
		}),
	})

	err := negativeIdempotencyReplay(ctx, env)
	require.Error(t, err, "200 first enqueue status must fail the replay case")
	assert.Contains(t, err.Error(), "200", "error must name the observed status")
	assert.Contains(t, err.Error(), "want 202", "error must name the expected 202 status")
}

// TestNegativeIdempotencyReplayRequiresWebhookID asserts the replay case
// rejects a 202 first enqueue body whose webhook_id is missing or empty.
func TestNegativeIdempotencyReplayRequiresWebhookID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	bodies := map[string][]byte{
		"missing": enqueueBody(t, map[string]string{}),
		"empty":   enqueueBody(t, wire.EnqueueWebhookResponse{WebhookID: ""}),
	}
	for label, body := range bodies {
		t.Run(label, func(t *testing.T) {
			g := gatewaytest.NewGateway()
			t.Cleanup(g.Close)
			env := invokeTestEnv(t, g)
			g.Script(http.MethodPost, webhooksPath, gatewaytest.ScriptStep{
				Status: http.StatusAccepted,
				Body:   body,
			})

			err := negativeIdempotencyReplay(ctx, env)
			require.Error(t, err, "202 without webhook_id must fail the replay case")
			assert.Contains(t, err.Error(), "webhook_id",
				"error must name the missing webhook_id")
		})
	}
}

// TestNegativeIdempotencyReplayPassesOnDefaultFake asserts the replay
// case passes against the canned fake, which answers 202 {webhook_id},
// replays the same key and body byte-identically, and denies the
// conflicting body 422 GW-HOOK-008.
func TestNegativeIdempotencyReplayPassesOnDefaultFake(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	g := gatewaytest.NewGateway()
	t.Cleanup(g.Close)
	env := invokeTestEnv(t, g)

	require.NoError(t, negativeIdempotencyReplay(ctx, env),
		"default fake answers 202 {webhook_id}, replays identically and denies the conflict")
}
