package conformance

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/konsulin-care/gateway-sdk-go/gatewaytest"
	"github.com/konsulin-care/gateway-sdk-go/wire"
)

// invokeTestEnv builds an env with a freshly generated chain signer and
// the async/sync listing service names.
func invokeTestEnv(t *testing.T, g *gatewaytest.Gateway) *Env {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return &Env{
		BaseURL:            g.URL(),
		PartyID:            "01HZYCONFORMANCEPARTY",
		Priv:               priv,
		ListingService:     "conformance-async-service",
		SyncListingService: "conformance-sync-service",
	}
}

// scriptInvokeSync scripts one 200 sync envelope answer for the invoke
// route with the given upstream status code.
func scriptInvokeSync(t *testing.T, g *gatewaytest.Gateway, upstreamStatus int) {
	t.Helper()
	body, err := json.Marshal(wire.SyncWebhookResponse{
		StatusCode:  upstreamStatus,
		Body:        `{"status":"healthy"}`,
		ContentType: "application/json",
		WebhookID:   "01HZYWEBHOOK000000001",
	})
	require.NoError(t, err)
	g.Script(http.MethodPost, "/v1/webhooks", gatewaytest.ScriptStep{
		Status: http.StatusOK,
		Body:   body,
	})
}

// TestInvokeCasesRegisteredBeforeResultCallback asserts invoke-async and
// invoke-sync appear in QCChainNames and the positive registry in order
// before result-callback.
func TestInvokeCasesRegisteredBeforeResultCallback(t *testing.T) {
	assert.Equal(t, []string{"invoke-async", "invoke-sync", "result-callback"},
		QCChainNames[len(QCChainNames)-3:],
		"QCChainNames must place invoke-async then invoke-sync before result-callback")

	var names []string
	for _, c := range Registry() {
		if c.Kind == KindPositive {
			names = append(names, c.Name)
		}
	}
	assert.Equal(t, QCChainNames, names,
		"positive registry must match QCChainNames order")
}

// TestRunInvokeAsync asserts the async case passes only on Mode async
// with a non-empty WebhookID and fails on wrong mode or error.
func TestRunInvokeAsync(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("passes on 202 async", func(t *testing.T) {
		g := gatewaytest.NewGateway()
		t.Cleanup(g.Close)
		env := invokeTestEnv(t, g)
		require.NoError(t, runInvokeAsync(ctx, env))

		recs := g.Recorded()
		require.Len(t, recs, 1)
		assert.Equal(t, http.MethodPost, recs[0].Method)
		assert.Equal(t, "/v1/webhooks", recs[0].Path)
		var body wire.EnqueueWebhookRequest
		require.NoError(t, json.Unmarshal(recs[0].Body, &body))
		assert.Equal(t, env.ListingService, body.Service,
			"invoke-async must call against the async listing service")
	})

	t.Run("fails on wrong mode", func(t *testing.T) {
		g := gatewaytest.NewGateway()
		t.Cleanup(g.Close)
		scriptInvokeSync(t, g, http.StatusOK)
		require.Error(t, runInvokeAsync(ctx, invokeTestEnv(t, g)))
	})

	t.Run("fails on error", func(t *testing.T) {
		g := gatewaytest.NewGateway()
		t.Cleanup(g.Close)
		g.Script(http.MethodPost, "/v1/webhooks", denyStep(t, http.StatusConflict, "GW-HOOK-010"))
		require.Error(t, runInvokeAsync(ctx, invokeTestEnv(t, g)))
	})

	t.Run("fails on empty webhook id", func(t *testing.T) {
		g := gatewaytest.NewGateway()
		t.Cleanup(g.Close)
		body, err := json.Marshal(wire.EnqueueWebhookResponse{})
		require.NoError(t, err)
		g.Script(http.MethodPost, "/v1/webhooks", gatewaytest.ScriptStep{
			Status: http.StatusAccepted, Body: body,
		})
		require.Error(t, runInvokeAsync(ctx, invokeTestEnv(t, g)))
	})
}

// TestRunInvokeSync asserts the sync case passes only on Mode sync with
// a non-nil envelope and 2xx upstream status_code, failing on wrong mode
// or non-2xx upstream status.
func TestRunInvokeSync(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("passes on 200 sync", func(t *testing.T) {
		g := gatewaytest.NewGateway()
		t.Cleanup(g.Close)
		scriptInvokeSync(t, g, http.StatusCreated)
		env := invokeTestEnv(t, g)
		require.NoError(t, runInvokeSync(ctx, env))

		recs := g.Recorded()
		require.Len(t, recs, 1)
		var body wire.EnqueueWebhookRequest
		require.NoError(t, json.Unmarshal(recs[0].Body, &body))
		assert.Equal(t, env.SyncListingService, body.Service,
			"invoke-sync must call against the sync listing service")
	})

	t.Run("fails on wrong mode", func(t *testing.T) {
		g := gatewaytest.NewGateway()
		t.Cleanup(g.Close)
		require.Error(t, runInvokeSync(ctx, invokeTestEnv(t, g)),
			"the canned 202 async answer must fail the sync case")
	})

	t.Run("fails on non-2xx upstream status", func(t *testing.T) {
		g := gatewaytest.NewGateway()
		t.Cleanup(g.Close)
		scriptInvokeSync(t, g, http.StatusInternalServerError)
		require.Error(t, runInvokeSync(ctx, invokeTestEnv(t, g)))
	})

	t.Run("fails on error", func(t *testing.T) {
		g := gatewaytest.NewGateway()
		t.Cleanup(g.Close)
		g.Script(http.MethodPost, "/v1/webhooks", denyStep(t, http.StatusConflict, "GW-HOOK-010"))
		require.Error(t, runInvokeSync(ctx, invokeTestEnv(t, g)))
	})
}
