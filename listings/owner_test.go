package listings

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

const ownerListingBody = `{"listing_id":"01HZYLISTING000001",` +
	`"provider_party_id":"01HZYPARTY0000000000","name":"Curated research data",` +
	`"endpoint_url":"https://provider.example.com/api/access","price":53200,` +
	`"currency":"IDR","state":"active","invocation":"commodity",` +
	`"price_scope":"party","metering":"gateway","mode":"async",` +
	`"billing":null,"period":null,"quota":null,"pending_deliveries":2}`

const ownerListBody = `{"listings":[` +
	`{"listing_id":"01HZYLISTING000001","provider_party_id":"01HZYPARTY0000000000",` +
	`"name":"Curated research data","price":53200,"currency":"IDR","state":"active",` +
	`"invocation":"commodity","price_scope":"party","metering":"gateway","mode":"async",` +
	`"billing":null,"period":null,"quota":null,"pending_deliveries":0},` +
	`{"listing_id":"01HZYLISTING000002","provider_party_id":"01HZYPARTY0000000000",` +
	`"name":"Paused feed","price":1000,"currency":"IDR","state":"paused",` +
	`"invocation":"webhook","price_scope":"party","metering":"provider","mode":"sync",` +
	`"billing":"one_time","period":"month","quota":10,"pending_deliveries":1}]}`

const notFoundBody = `{"error":{"code":"GW-PAY-005","message":"listing not found",` +
	`"request_id":"gatewaytest-fake"}}`

// ownerRecord is one request observed in front of gatewaytest with the
// raw query preserved (RecordedRequest.Path drops the query).
type ownerRecord struct {
	method   string
	path     string
	rawQuery string
	auth     string
	idem     string
}

// ownerScript configures one response for an owner route pattern.
type ownerScript struct {
	pattern string
	status  int
	body    []byte
}

// ownerFake fronts a gatewaytest.Gateway with a recording proxy. The two
// v0.2.0 owner routes are scripted on gatewaytest; while its route table
// lacks them the proxy supplies the same scripted response instead of
// the unmatched 404.
type ownerFake struct {
	mu        sync.Mutex
	records   []ownerRecord
	fallbacks map[string]ownerScript
	upstream  string
}

func (f *ownerFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.records = append(f.records, ownerRecord{
		method:   r.Method,
		path:     r.URL.Path,
		rawQuery: r.URL.RawQuery,
		auth:     r.Header.Get("Authorization"),
		idem:     r.Header.Get("Idempotency-Key"),
	})
	f.mu.Unlock()

	req, err := http.NewRequestWithContext(r.Context(), r.Method,
		f.upstream+r.URL.RequestURI(), nil)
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
	body, _ := io.ReadAll(resp.Body)
	status := resp.StatusCode
	contentType := resp.Header.Get("Content-Type")
	if status == http.StatusNotFound && strings.TrimSpace(string(body)) == "404 page not found" {
		key := "/v1/listings/{id}"
		if r.URL.Path == "/v1/listings/mine" {
			key = "/v1/listings/mine"
		}
		if step, ok := f.fallbacks[key]; ok {
			status = step.status
			body = step.body
			contentType = "application/json"
		}
	}
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (f *ownerFake) recorded() []ownerRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]ownerRecord, len(f.records))
	copy(out, f.records)
	return out
}

// newOwnerFixture wires gatewaytest, a recording proxy, and a listings
// client signed by an Ed25519 key. Each script is queued on gatewaytest
// and also registered as the proxy fallback for its route pattern.
func newOwnerFixture(t *testing.T, scripts ...ownerScript) (*ownerFake, *Client, ed25519.PrivateKey) {
	t.Helper()
	g := gatewaytest.NewGateway()
	t.Cleanup(g.Close)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	fake := &ownerFake{fallbacks: make(map[string]ownerScript, len(scripts)), upstream: g.URL()}
	for _, step := range scripts {
		g.Script(http.MethodGet, step.pattern, gatewaytest.ScriptStep{
			Status: step.status,
			Body:   step.body,
		})
		fake.fallbacks[step.pattern] = step
	}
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

// assertOwnerPartyAuth asserts a request carries a valid party token
// signed by priv and no Idempotency-Key.
func assertOwnerPartyAuth(t *testing.T, rec ownerRecord, priv ed25519.PrivateKey) {
	t.Helper()
	assert.Empty(t, rec.idem, "owner reads must not send an Idempotency-Key")
	require.True(t, strings.HasPrefix(rec.auth, "Bearer "), "owner reads require party auth")
	pub := priv.Public().(ed25519.PublicKey)
	_, _, err := jws.VerifyEd25519(pub, []byte(strings.TrimPrefix(rec.auth, "Bearer ")))
	require.NoError(t, err, "owner read must carry a token signed by the client signer")
}

// TestGetOwnerListing covers assertion 1: Get sends GET
// /v1/listings/{id} with party auth, a path-escaped id, and no
// Idempotency-Key, and decodes the owner listing DTO.
func TestGetOwnerListing(t *testing.T) {
	fake, ls, priv := newOwnerFixture(t, ownerScript{
		pattern: "/v1/listings/{id}", status: http.StatusOK, body: []byte(ownerListingBody),
	})
	id := "listing/with space"
	resp, err := ls.Get(context.Background(), id)
	require.NoError(t, err)
	assert.Equal(t, "01HZYLISTING000001", resp.ListingID)
	assert.Equal(t, "active", resp.State)
	assert.Equal(t, "async", resp.Mode)
	assert.Equal(t, 2, resp.PendingDeliveries)
	assert.Nil(t, resp.Billing)

	recs := fake.recorded()
	require.Len(t, recs, 1)
	rec := recs[0]
	assert.Equal(t, http.MethodGet, rec.method)
	assert.Equal(t, "/v1/listings/"+url.PathEscape(id), rec.path)
	assertOwnerPartyAuth(t, rec, priv)
}

// TestListMineOwnerListings covers assertion 2: ListMine sends GET
// /v1/listings/mine with party auth and no Idempotency-Key, decodes
// every state, and WithMineName sets an exact name query only when
// non-empty.
func TestListMineOwnerListings(t *testing.T) {
	step := ownerScript{pattern: "/v1/listings/mine", status: http.StatusOK, body: []byte(ownerListBody)}
	fake, ls, priv := newOwnerFixture(t, step, step, step)

	resp, err := ls.ListMine(context.Background())
	require.NoError(t, err)
	require.Len(t, resp.Listings, 2)
	assert.Equal(t, "active", resp.Listings[0].State)
	assert.Equal(t, "paused", resp.Listings[1].State)
	rec := fake.recorded()[0]
	assert.Equal(t, http.MethodGet, rec.method)
	assert.Equal(t, "/v1/listings/mine", rec.path)
	assert.Empty(t, rec.rawQuery, "ListMine without options sends no query string")
	assertOwnerPartyAuth(t, rec, priv)

	_, err = ls.ListMine(context.Background(), WithMineName(""))
	require.NoError(t, err)
	assert.Empty(t, fake.recorded()[1].rawQuery, "an empty name sets no query parameter")

	_, err = ls.ListMine(context.Background(), WithMineName("Curated research data"))
	require.NoError(t, err)
	q, err := url.ParseQuery(fake.recorded()[2].rawQuery)
	require.NoError(t, err)
	assert.Equal(t, "Curated research data", q.Get("name"))
}

// TestOwnerReadsPropagateGateway404 covers assertion 3: both Get and
// ListMine surface the gateway's 404 GW-PAY-005 envelope as *wire.Error.
func TestOwnerReadsPropagateGateway404(t *testing.T) {
	errGet := ownerScript{pattern: "/v1/listings/{id}", status: http.StatusNotFound, body: []byte(notFoundBody)}
	errMine := ownerScript{pattern: "/v1/listings/mine", status: http.StatusNotFound, body: []byte(notFoundBody)}
	_, ls, _ := newOwnerFixture(t, errGet, errMine)

	_, err := ls.Get(context.Background(), "01HZYLISTINGUNKNOWN")
	var wireErr *wire.Error
	require.Error(t, err)
	require.True(t, errors.As(err, &wireErr), "Get must surface *wire.Error")
	assert.Equal(t, http.StatusNotFound, wireErr.Status)
	assert.Equal(t, "GW-PAY-005", wireErr.Code)

	_, err = ls.ListMine(context.Background())
	wireErr = nil
	require.Error(t, err)
	require.True(t, errors.As(err, &wireErr), "ListMine must surface *wire.Error")
	assert.Equal(t, http.StatusNotFound, wireErr.Status)
	assert.Equal(t, "GW-PAY-005", wireErr.Code)
}
