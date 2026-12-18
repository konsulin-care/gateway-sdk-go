package listings

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/konsulin-care/gateway-sdk-go/client"
	"github.com/konsulin-care/gateway-sdk-go/gatewaytest"
	"github.com/konsulin-care/gateway-sdk-go/internal/jws"
	"github.com/konsulin-care/gateway-sdk-go/wire"
)

const updateListingBody = `{"listing_id":"01HZYLISTING000001",` +
	`"provider_party_id":"01HZYPARTY0000000000","name":"Curated research data",` +
	`"description":"Updated detail","endpoint_url":"https://provider.example.com/api/access",` +
	`"price":54000,"currency":"IDR","state":"paused","invocation":"webhook",` +
	`"price_scope":"party","metering":"gateway","mode":"sync"}`

const updateNotFoundBody = `{"error":{"code":"GW-PAY-005","message":"listing not found",` +
	`"request_id":"gatewaytest-fake"}}`

// updateRecord is one PATCH request observed in front of gatewaytest.
type updateRecord struct {
	method string
	path   string
	auth   string
	idem   string
	body   []byte
}

// updateFake fronts a gatewaytest.Gateway and records each request with
// its body. It also supplies the scripted PATCH response when gatewaytest's
// route table has no PATCH row yet, mirroring the owner-read fixture.
type updateFake struct {
	mu       sync.Mutex
	records  []updateRecord
	upstream string
	status   int
	body     []byte
}

func (f *updateFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.records = append(f.records, updateRecord{
		method: r.Method,
		path:   r.URL.Path,
		auth:   r.Header.Get("Authorization"),
		idem:   r.Header.Get("Idempotency-Key"),
		body:   body,
	})
	f.mu.Unlock()

	req, err := http.NewRequestWithContext(r.Context(), r.Method,
		f.upstream+r.URL.RequestURI(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	for name, values := range r.Header {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(resp.Body)
	status := resp.StatusCode
	contentType := resp.Header.Get("Content-Type")
	if status == http.StatusNotFound && strings.TrimSpace(string(respBody)) == "404 page not found" {
		status = f.status
		respBody = f.body
		contentType = "application/json"
	}
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	w.WriteHeader(status)
	_, _ = w.Write(respBody)
}

func (f *updateFake) recorded() []updateRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]updateRecord, len(f.records))
	copy(out, f.records)
	return out
}

// newUpdateFixture wires gatewaytest, a recording proxy, and a listings
// client signed by an Ed25519 key.
func newUpdateFixture(t *testing.T, status int, body []byte) (*updateFake, *Client, ed25519.PrivateKey) {
	t.Helper()
	g := gatewaytest.NewGateway()
	t.Cleanup(g.Close)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	g.Script(http.MethodPatch, "/v1/listings/{id}", gatewaytest.ScriptStep{
		Status: status,
		Body:   body,
	})
	fake := &updateFake{upstream: g.URL(), status: status, body: body}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	cli, err := client.New(
		client.WithBaseURL(srv.URL),
		client.WithInsecureTransport(),
		client.WithSigner(testPartyID, priv),
	)
	require.NoError(t, err)
	ls, err := New(cli)
	require.NoError(t, err)
	return fake, ls, priv
}

// TestUpdateSendsPatchWithPartyAuth covers assertion 1: Update sends
// PATCH /v1/listings/{id} with party auth, a path-escaped id, and an
// Idempotency-Key, and decodes the UpdateListingResponse.
func TestUpdateSendsPatchWithPartyAuth(t *testing.T) {
	fake, ls, priv := newUpdateFixture(t, http.StatusOK, []byte(updateListingBody))
	id := "listing/with space"
	resp, err := ls.Update(context.Background(), id, wire.UpdateListingRequest{
		State: strPtr("paused"),
	})
	require.NoError(t, err)
	assert.Equal(t, "01HZYLISTING000001", resp.ListingID)
	assert.Equal(t, "Curated research data", resp.Name)
	assert.Equal(t, "paused", resp.State)
	assert.Equal(t, "sync", resp.Mode)
	assert.Equal(t, int64(54000), resp.Price)
	assert.Equal(t, "Updated detail", resp.Description, "description decodes from the response")

	recs := fake.recorded()
	require.Len(t, recs, 1)
	rec := recs[0]
	assert.Equal(t, http.MethodPatch, rec.method)
	assert.Equal(t, "/v1/listings/"+url.PathEscape(id), rec.path)
	require.NotEmpty(t, rec.idem, "Update requires an Idempotency-Key")
	require.True(t, strings.HasPrefix(rec.auth, "Bearer "), "Update must carry a party token")
	pub := priv.Public().(ed25519.PublicKey)
	_, _, err = jws.VerifyEd25519(pub, []byte(strings.TrimPrefix(rec.auth, "Bearer ")))
	require.NoError(t, err, "Update must be signed by the client signer")
}

// TestUpdateMarshalsOnlySetMutableFields covers assertion 2: Update
// marshals only the provided pointer fields and never sends unknown
// patch keys.
func TestUpdateMarshalsOnlySetMutableFields(t *testing.T) {
	fake, ls, _ := newUpdateFixture(t, http.StatusOK, []byte(updateListingBody))
	desc := "Updated detail"
	price := int64(54000)
	quota := int64(25)
	_, err := ls.Update(context.Background(), "01HZYLISTING000001", wire.UpdateListingRequest{
		Description: &desc,
		Price:       &price,
		Quota:       &quota,
	})
	require.NoError(t, err)

	recs := fake.recorded()
	require.Len(t, recs, 1)
	var raw map[string]any
	require.NoError(t, json.Unmarshal(recs[0].body, &raw))
	assert.Equal(t, map[string]any{
		"description": "Updated detail",
		"price":       float64(54000),
		"quota":       float64(25),
	}, raw, "only set mutable pointer fields are sent, with no unknown patch keys")
}

// TestUpdatePropagatesGatewayError asserts a gateway failure surfaces as
// *wire.Error.
func TestUpdatePropagatesGatewayError(t *testing.T) {
	_, ls, _ := newUpdateFixture(t, http.StatusNotFound, []byte(updateNotFoundBody))
	_, err := ls.Update(context.Background(), "01HZYLISTINGUNKNOWN", wire.UpdateListingRequest{})
	var wireErr *wire.Error
	require.Error(t, err)
	require.True(t, errors.As(err, &wireErr), "Update must surface *wire.Error")
	assert.Equal(t, http.StatusNotFound, wireErr.Status)
	assert.Equal(t, "GW-PAY-005", wireErr.Code)
}

// strPtr returns a pointer to s.
func strPtr(s string) *string { return &s }
