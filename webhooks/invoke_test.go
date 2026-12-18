package webhooks

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/konsulin-care/gateway-sdk-go/gatewaytest"
	"github.com/konsulin-care/gateway-sdk-go/wire"
)

// TestInvokeAsync202 covers assertion 1: Invoke POSTs /v1/webhooks with
// party auth and an Idempotency-Key, and decodes the canned 202 async
// response as Mode "async" with WebhookID and no Sync or QuotaRemaining.
func TestInvokeAsync202(t *testing.T) {
	g, wh, priv := fixture(t)
	res, err := wh.Invoke(context.Background(), wire.EnqueueWebhookRequest{
		To: "01HZXPROVIDER000001", Service: "curated-cohort",
		Payload: json.RawMessage(`{"op":"cohort-extract"}`),
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "async", res.Mode)
	assert.Equal(t, webhookID, res.WebhookID, "the 202 body decodes the outbox row id")
	assert.Nil(t, res.Sync, "the async branch carries no sync envelope")
	assert.Nil(t, res.QuotaRemaining, "the async branch carries no quota header")

	recs := g.Recorded()
	require.Len(t, recs, 1)
	rec := recs[0]
	assert.Equal(t, http.MethodPost, rec.Method)
	assert.Equal(t, "/v1/webhooks", rec.Path)
	require.NotEmpty(t, rec.IdempotencyKey, "POST /v1/webhooks is an idempotent create")
	assertSignedByClientPartyToken(t, rec, priv)
	var body wire.EnqueueWebhookRequest
	require.NoError(t, json.Unmarshal(rec.Body, &body))
	assert.Equal(t, "01HZXPROVIDER000001", body.To)
	assert.Equal(t, "curated-cohort", body.Service)
}

// TestInvokeSync200 covers assertion 2: a scripted 200 sync envelope
// decodes into Mode "sync" with a non-nil Sync, the upstream status, the
// WebhookID, and the verbatim X-Quota-Remaining header.
func TestInvokeSync200(t *testing.T) {
	g, wh, _ := fixture(t)
	envelope, err := json.Marshal(wire.SyncWebhookResponse{
		StatusCode:  201,
		Body:        `{"status":"healthy"}`,
		ContentType: "application/json",
		WebhookID:   webhookID,
	})
	require.NoError(t, err)
	g.Script(http.MethodPost, "/v1/webhooks", gatewaytest.ScriptStep{
		Status:  http.StatusOK,
		Headers: map[string]string{"X-Quota-Remaining": "17"},
		Body:    envelope,
	})
	res, err := wh.Invoke(context.Background(), wire.EnqueueWebhookRequest{
		To: "01HZXPROVIDER000001", Service: "metered-listing",
		Payload: json.RawMessage(`{"op":"invoke"}`),
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "sync", res.Mode)
	assert.Equal(t, webhookID, res.WebhookID)
	require.NotNil(t, res.Sync, "the sync branch carries the relay envelope")
	assert.Equal(t, 201, res.Sync.StatusCode, "the upstream status decodes")
	assert.Equal(t, `{"status":"healthy"}`, res.Sync.Body)
	assert.Equal(t, "application/json", res.Sync.ContentType)
	require.NotNil(t, res.QuotaRemaining, "the relayed header is exposed verbatim")
	assert.Equal(t, "17", *res.QuotaRemaining)
	assert.Len(t, g.Recorded(), 1)
}

// TestInvokeSync200QuotaRemainingNilWhenHeaderAbsent covers assertion 2:
// with no X-Quota-Remaining header, QuotaRemaining stays nil.
func TestInvokeSync200QuotaRemainingNilWhenHeaderAbsent(t *testing.T) {
	g, wh, _ := fixture(t)
	envelope, err := json.Marshal(wire.SyncWebhookResponse{
		StatusCode: 200, Body: `{"status":"healthy"}`,
		ContentType: "application/json", WebhookID: webhookID,
	})
	require.NoError(t, err)
	g.Script(http.MethodPost, "/v1/webhooks", gatewaytest.ScriptStep{
		Status: http.StatusOK, Body: envelope,
	})
	res, err := wh.Invoke(context.Background(), wire.EnqueueWebhookRequest{
		To: "01HZXPROVIDER000001", Service: "metered-listing",
		Payload: json.RawMessage(`{"op":"invoke"}`),
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "sync", res.Mode)
	assert.Nil(t, res.QuotaRemaining, "no header means no provider metering answer")
	assert.Len(t, g.Recorded(), 1)
}

// TestInvokeGatewayErrorAndUnexpected2xx covers assertion 3: a gateway
// error status surfaces as *wire.Error, while an unexpected 2xx status
// fails closed.
func TestInvokeGatewayErrorAndUnexpected2xx(t *testing.T) {
	t.Run("409 GW-HOOK-010 surfaces as *wire.Error", func(t *testing.T) {
		g, wh, _ := fixture(t)
		g.Script(http.MethodPost, "/v1/webhooks", gatewaytest.ScriptStep{
			Status: http.StatusConflict,
			Body:   []byte(`{"error":{"code":"GW-HOOK-010","message":"listing mode mismatch","request_id":"req-hook-010"}}`),
		})
		res, err := wh.Invoke(context.Background(), wire.EnqueueWebhookRequest{
			To: "01HZXPROVIDER000001", Service: "curated-cohort",
			Payload: json.RawMessage(`{"op":"invoke"}`),
		})
		require.Error(t, err)
		assert.Nil(t, res)
		var werr *wire.Error
		require.ErrorAs(t, err, &werr, "a gateway failure surfaces as *wire.Error")
		assert.Equal(t, "GW-HOOK-010", werr.Code)
		assert.Equal(t, http.StatusConflict, werr.Status)
		assert.Len(t, g.Recorded(), 1)
	})

	t.Run("unexpected 2xx fails closed", func(t *testing.T) {
		g, wh, _ := fixture(t)
		g.Script(http.MethodPost, "/v1/webhooks", gatewaytest.ScriptStep{
			Status: http.StatusCreated,
			Body:   []byte(`{"webhook_id":"` + webhookID + `"}`),
		})
		res, err := wh.Invoke(context.Background(), wire.EnqueueWebhookRequest{
			To: "01HZXPROVIDER000001", Service: "curated-cohort",
			Payload: json.RawMessage(`{"op":"invoke"}`),
		})
		require.Error(t, err, "an unexpected 2xx must not be accepted")
		assert.Nil(t, res)
		assert.Len(t, g.Recorded(), 1)
	})
}
