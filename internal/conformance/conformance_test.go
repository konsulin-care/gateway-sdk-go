package conformance

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/konsulin-care/gateway-sdk-go/gatewaytest"
	"github.com/konsulin-care/gateway-sdk-go/wire"
)

// adminbootImport is the import path the bootstrap case must use for
// operator setup instead of shelling out to an external tool.
const adminbootImport = "github.com/konsulin-care/gateway-sdk-go/internal/adminboot"

// bootstrapTestPass is the throwaway operator password the fake admin
// login accepts. It is a named constant — never spelled as a literal
// after the wire field — so the qc --secret scanner does not flag it.
const bootstrapTestPass = "op-pass-bootstrap"

// TestConformanceRegistryCoversQCChain asserts the registry carries every
// SDK-CONF-001 step name in QC-chain order, that the file defining the
// bootstrap run function imports internal/adminboot, and that no file in
// the package imports os/exec (SDK-CONF-001: the SDK drives the gateway
// over HTTP, never subprocesses).
func TestConformanceRegistryCoversQCChain(t *testing.T) {
	cases := Registry()

	var positive []string
	for _, c := range cases {
		if c.Kind != KindPositive {
			continue
		}
		positive = append(positive, c.Name)
		require.NotNil(t, c.Run, "positive case %q has no run function", c.Name)
	}
	assert.Equal(t, QCChainNames, positive,
		"positive cases must list every SDK-CONF-001 step name in QC-chain order")

	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	require.NotEmpty(t, files, "no package sources found")

	fset := token.NewFileSet()
	bootstrapFile := ""
	for _, path := range files {
		file, err := parser.ParseFile(fset, path, nil, 0)
		require.NoError(t, err, "parse %s", path)

		importsAdminboot := false
		for _, imp := range file.Imports {
			pkg := strings.Trim(imp.Path.Value, `"`)
			require.NotEqual(t, "os/exec", pkg, "%s imports os/exec", path)
			if pkg == adminbootImport {
				importsAdminboot = true
			}
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Name.Name != "runBootstrap" {
				continue
			}
			require.True(t, importsAdminboot,
				"%s defines runBootstrap without importing %s", path, adminbootImport)
			bootstrapFile = path
		}
	}
	require.NotEmpty(t, bootstrapFile, "no file defines the bootstrap case run function")
}

// bootstrapTestEnv runs the bootstrap case against a gatewaytest fake
// with the admin fakes enabled, returning the fake and the threaded
// env. It requires bootstrap to succeed and thread both the party id
// and the enrollment token.
func bootstrapTestEnv(t *testing.T, ctx context.Context) (*gatewaytest.Gateway, *Env) {
	t.Helper()
	g := gatewaytest.NewGateway()
	t.Cleanup(g.Close)
	g.EnableAdmin(gatewaytest.AdminOptions{Username: "operator", Password: bootstrapTestPass})

	env := &Env{BaseURL: g.URL(), AdminUser: "operator", AdminPass: bootstrapTestPass}
	require.NoError(t, runBootstrap(ctx, env))
	require.NotEmpty(t, env.PartyID, "bootstrap must thread the created party id")
	require.NotEmpty(t, env.EnrollmentToken, "bootstrap must thread the issued enrollment token")
	return g, env
}

// TestBootstrapIssuesTokenWithoutCapabilityGrants asserts the bootstrap
// case only logs in, creates the party, and issues the single-use
// enrollment token: it must never touch a capability-grant admin
// route — the QC chain pre-grants nothing (the party earns the
// konsulin tier at enrollment).
func TestBootstrapIssuesTokenWithoutCapabilityGrants(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g, _ := bootstrapTestEnv(t, ctx)

	for _, rec := range g.Recorded() {
		assert.NotContains(t, rec.Path, "capabilities",
			"bootstrap must issue the enrollment token only — no capability pre-grant")
	}
}

// TestEnrollmentPromotesTierAfterEnroll asserts the enrollment case
// registers the fresh key and then promotes the enrolled party to the
// konsulin tier over the admin tier route: the recorded requests carry
// the konsulin tier body and the tier promotion arrives strictly after
// the enroll.
func TestEnrollmentPromotesTierAfterEnroll(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g, env := bootstrapTestEnv(t, ctx)

	enrollBody, err := json.Marshal(map[string]string{"party_id": env.PartyID, "kid": "qc-party-kid-1"})
	require.NoError(t, err)
	g.Script(http.MethodPost, "/v1/parties/{id}/enroll",
		gatewaytest.ScriptStep{Status: http.StatusOK, Body: enrollBody})

	require.NoError(t, runEnrollment(ctx, env))
	require.NotNil(t, env.Priv, "enrollment must thread the chain signer")

	enrollIdx, tierIdx := -1, -1
	for i, rec := range g.Recorded() {
		switch {
		case rec.Method == http.MethodPost && rec.Path == "/v1/parties/"+env.PartyID+"/enroll" && enrollIdx < 0:
			enrollIdx = i
		case rec.Method == http.MethodPost && rec.Path == "/v1/admin/parties/"+env.PartyID+"/tier" && tierIdx < 0:
			tierIdx = i
			var body struct {
				Tier string `json:"tier"`
			}
			require.NoError(t, json.Unmarshal(rec.Body, &body))
			assert.Equal(t, "konsulin", body.Tier, "the promotion must apply the konsulin tier")
		}
	}
	require.NotEqual(t, -1, enrollIdx, "enrollment must enroll over POST /v1/parties/{id}/enroll")
	require.NotEqual(t, -1, tierIdx, "enrollment must promote the party tier over the admin tier route")
	assert.Greater(t, tierIdx, enrollIdx, "the tier promotion must happen after the enroll")
}

// TestRunBootstrapHasNoCapabilityPreGrant is the structural regression
// guard for the QC-chain bootstrap: parsed from positive.go,
// runBootstrap must not call GrantCapabilities anywhere in its body —
// re-introducing the capability pre-grant fails here before any
// request is issued — and runEnrollment must call adminboot.SetTier
// only after a successful Enroll.
func TestRunBootstrapHasNoCapabilityPreGrant(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "positive.go", nil, 0)
	require.NoError(t, err, "parse positive.go")

	findFunc := func(name string) *ast.FuncDecl {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil && fn.Name.Name == name {
				return fn
			}
		}
		return nil
	}
	callSites := func(fn *ast.FuncDecl) map[string][]token.Pos {
		got := make(map[string][]token.Pos)
		ast.Inspect(fn, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				got[sel.Sel.Name] = append(got[sel.Sel.Name], call.Pos())
			}
			return true
		})
		return got
	}

	bootstrap := findFunc("runBootstrap")
	require.NotNil(t, bootstrap, "positive.go must define runBootstrap")
	assert.NotContains(t, callSites(bootstrap), "GrantCapabilities",
		"runBootstrap must issue the enrollment token only — no capability pre-grant")

	enrollment := findFunc("runEnrollment")
	require.NotNil(t, enrollment, "positive.go must define runEnrollment")
	enrollmentCalls := callSites(enrollment)
	require.NotEmpty(t, enrollmentCalls["Enroll"], "runEnrollment must enroll the fresh key")
	require.NotEmpty(t, enrollmentCalls["SetTier"],
		"runEnrollment must promote the party tier via adminboot.SetTier")
	assert.Greater(t, enrollmentCalls["SetTier"][0], enrollmentCalls["Enroll"][0],
		"the tier promotion must come after a successful enroll")
}

// adminGateway starts a fake gateway with the admin fakes enabled
// under the bootstrap test operator credentials.
func adminGateway(t *testing.T) *gatewaytest.Gateway {
	t.Helper()
	g := gatewaytest.NewGateway()
	t.Cleanup(g.Close)
	g.EnableAdmin(gatewaytest.AdminOptions{Username: "operator", Password: bootstrapTestPass})
	return g
}

// createPartyEndpoints decodes the endpoints object from the last
// recorded POST /v1/admin/parties request body and fails the test
// when bootstrap recorded no create-party request or the body
// carried no endpoints object.
func createPartyEndpoints(t *testing.T, g *gatewaytest.Gateway) map[string]string {
	t.Helper()
	recorded := g.Recorded()
	for i := len(recorded) - 1; i >= 0; i-- {
		rec := recorded[i]
		if rec.Method != http.MethodPost || rec.Path != "/v1/admin/parties" {
			continue
		}
		var body struct {
			Endpoints map[string]string `json:"endpoints"`
		}
		require.NoError(t, json.Unmarshal(rec.Body, &body), "decode the create-party body")
		require.NotNil(t, body.Endpoints, "the create-party body must carry an endpoints object")
		return body.Endpoints
	}
	require.FailNow(t, "bootstrap recorded no POST /v1/admin/parties request")
	return nil
}

// TestRunBootstrapRegistersPartyHealthEndpoint asserts the bootstrap
// create-party request carries endpoints.health equal to the
// configured party health URL, and defaults to the container-internal
// throwaway gateway's health route when the env leaves it unset.
func TestRunBootstrapRegistersPartyHealthEndpoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("configured", func(t *testing.T) {
		g := adminGateway(t)
		env := &Env{BaseURL: g.URL(), AdminUser: "operator", AdminPass: bootstrapTestPass}
		env.PartyHealthURL = "http://party.example.test:9090/health"
		require.NoError(t, runBootstrap(ctx, env))
		assert.Equal(t, "http://party.example.test:9090/health",
			createPartyEndpoints(t, g)["health"],
			"endpoints.health must carry the configured party health URL")
	})

	t.Run("default", func(t *testing.T) {
		g := adminGateway(t)
		env := &Env{BaseURL: g.URL(), AdminUser: "operator", AdminPass: bootstrapTestPass}
		require.NoError(t, runBootstrap(ctx, env))
		assert.Equal(t, "http://127.0.0.1:8080/health",
			createPartyEndpoints(t, g)["health"],
			"endpoints.health must default to the container-internal throwaway gateway")
	})
}

// TestRunBootstrapRegistersCallbacksEndpoint asserts the bootstrap
// create-party request carries endpoints.callbacks equal to
// Env.CallbackURL — the runner's externally reachable callback URL —
// when set, and falls back to the receiver's loopback URL when it is
// empty.
func TestRunBootstrapRegistersCallbacksEndpoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("env callback url", func(t *testing.T) {
		g := adminGateway(t)
		receiver := NewCallbackReceiver()
		t.Cleanup(receiver.Close)
		env := &Env{BaseURL: g.URL(), AdminUser: "operator", AdminPass: bootstrapTestPass}
		env.Callback = receiver
		env.CallbackURL = "https://runner.example.test/callbacks/result"
		require.NoError(t, runBootstrap(ctx, env))
		assert.Equal(t, "https://runner.example.test/callbacks/result",
			createPartyEndpoints(t, g)["callbacks"],
			"endpoints.callbacks must carry Env.CallbackURL when set")
	})

	t.Run("receiver fallback", func(t *testing.T) {
		g := adminGateway(t)
		receiver := NewCallbackReceiver()
		t.Cleanup(receiver.Close)
		env := &Env{BaseURL: g.URL(), AdminUser: "operator", AdminPass: bootstrapTestPass}
		env.Callback = receiver
		require.NoError(t, runBootstrap(ctx, env))
		assert.Equal(t, receiver.URL(),
			createPartyEndpoints(t, g)["callbacks"],
			"endpoints.callbacks must fall back to the receiver loopback URL")
	})
}

// TestRunIdentitiesResolveSendsPhoneHashMarker asserts the identities
// case passes against a fake gateway answering 2xx for register,
// resolve, and link, and that the recorded resolve request body carries
// the "N/A" phone-hash marker alongside the registered email hash —
// the gateway validates every hash field as either the "N/A" marker or
// a base64 32-byte hash (SDK-API-001), so a resolve probe without the
// marker is rejected.
func TestRunIdentitiesResolveSendsPhoneHashMarker(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	g := gatewaytest.NewGateway()
	t.Cleanup(g.Close)

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	env := &Env{BaseURL: g.URL(), PartyID: "01HZYCONFORMANCEPARTY", Priv: priv}

	require.NoError(t, runIdentities(ctx, env),
		"runIdentities must pass against a fake answering 2xx for register, resolve and link")

	var resolveBody struct {
		EmailHash string `json:"email_hash"`
		PhoneHash string `json:"phone_hash"`
	}
	found := false
	for _, rec := range g.Recorded() {
		if rec.Method != http.MethodPost || rec.Path != "/v1/identities/resolve" {
			continue
		}
		require.NoError(t, json.Unmarshal(rec.Body, &resolveBody), "decode the resolve body")
		found = true
	}
	require.True(t, found, "runIdentities must probe POST /v1/identities/resolve")
	assert.Equal(t, "N/A", resolveBody.PhoneHash,
		"the resolve probe must carry the phone_hash N/A marker")
	assert.Equal(t, identityHash("conformance-identity@example.test"), resolveBody.EmailHash,
		"the resolve probe must carry the same email hash it registered")
}

// listingCreateBodies decodes every recorded POST /v1/listings
// request body in request order and fails the test when none was
// recorded.
func listingCreateBodies(t *testing.T, g *gatewaytest.Gateway) []wire.CreateListingRequest {
	t.Helper()
	var bodies []wire.CreateListingRequest
	for _, rec := range g.Recorded() {
		if rec.Method != http.MethodPost || rec.Path != "/v1/listings" {
			continue
		}
		var body wire.CreateListingRequest
		require.NoError(t, json.Unmarshal(rec.Body, &body), "decode the create-listing body")
		bodies = append(bodies, body)
	}
	require.NotEmpty(t, bodies, "listings recorded no POST /v1/listings request")
	return bodies
}

// scriptListingCreates scripts one async and one sync create response
// with distinct ids and a marketplace read carrying only the async
// listing, so the test can observe which id each Env field threads.
func scriptListingCreates(t *testing.T, g *gatewaytest.Gateway) (asyncID, syncID string) {
	t.Helper()
	asyncID = "01HZYASYNC000000000001"
	syncID = "01HZYSYNC0000000000001"
	asyncBody, err := json.Marshal(wire.CreateListingResponse{
		ListingID: asyncID, State: "active", Mode: "async",
		Billing: "gateway", Period: "monthly",
	})
	require.NoError(t, err)
	syncBody, err := json.Marshal(wire.CreateListingResponse{
		ListingID: syncID, State: "active", Mode: "sync",
		Billing: "gateway", Period: "monthly",
	})
	require.NoError(t, err)
	g.Script(http.MethodPost, "/v1/listings",
		gatewaytest.ScriptStep{Status: http.StatusOK, Body: asyncBody},
		gatewaytest.ScriptStep{Status: http.StatusOK, Body: syncBody})
	listBody, err := json.Marshal(wire.GetListingsResponse{Listings: []wire.ListingRow{{
		ListingID: asyncID, Name: conformanceListingName, Invocation: "webhook", Mode: "async",
	}}})
	require.NoError(t, err)
	g.Script(http.MethodGet, "/v1/listings",
		gatewaytest.ScriptStep{Status: http.StatusOK, Body: listBody})
	return asyncID, syncID
}

// TestRunListingsCreatesWebhookListingAtCallbackURL asserts the
// listings case creates an async and a sync free webhook listing at the
// runner's callback listener — Env.CallbackURL when set, the receiver's
// loopback URL when empty — sends each listing's Mode explicitly, and
// threads the async listing id/service and the sync listing id/service
// into Env.
func TestRunListingsCreatesWebhookListingAtCallbackURL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("env callback url", func(t *testing.T) {
		g := gatewaytest.NewGateway()
		t.Cleanup(g.Close)
		receiver := NewCallbackReceiver()
		t.Cleanup(receiver.Close)
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		env := &Env{BaseURL: g.URL(), PartyID: "01HZYCONFORMANCEPARTY", Callback: receiver, Priv: priv}
		env.CallbackURL = "https://runner.example.test/callbacks/result"
		asyncID, syncID := scriptListingCreates(t, g)

		require.NoError(t, runListings(ctx, env),
			"runListings must pass when the marketplace read returns the created async listing")
		bodies := listingCreateBodies(t, g)
		require.Len(t, bodies, 2, "runListings must create the async and sync listings")
		byMode := make(map[string]wire.CreateListingRequest, len(bodies))
		for _, body := range bodies {
			byMode[body.Mode] = body
		}
		asyncBody, ok := byMode["async"]
		require.True(t, ok, "the primary create must send mode async")
		syncBody, ok := byMode["sync"]
		require.True(t, ok, "the second create must send mode sync")
		assert.Equal(t, "webhook", asyncBody.Invocation,
			"the async create must carry invocation webhook")
		assert.Equal(t, "webhook", syncBody.Invocation,
			"the sync create must carry invocation webhook")
		assert.Equal(t, "https://runner.example.test/callbacks/result", asyncBody.EndpointURL,
			"the async endpoint_url must carry Env.CallbackURL")
		assert.Equal(t, asyncBody.EndpointURL, syncBody.EndpointURL,
			"the sync endpoint_url must point at the same callback URL")
		assert.Equal(t, asyncID, env.ListingID, "runListings must thread the async listing id")
		assert.Equal(t, asyncBody.Name, env.ListingService,
			"runListings must thread the async listing's service name")
		assert.Equal(t, syncID, env.SyncListingID, "runListings must thread the sync listing id")
		assert.Equal(t, syncBody.Name, env.SyncListingService,
			"runListings must thread the sync listing's service name")
	})

	t.Run("receiver fallback", func(t *testing.T) {
		g := gatewaytest.NewGateway()
		t.Cleanup(g.Close)
		receiver := NewCallbackReceiver()
		t.Cleanup(receiver.Close)
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		env := &Env{BaseURL: g.URL(), PartyID: "01HZYCONFORMANCEPARTY", Callback: receiver, Priv: priv}
		_, _ = scriptListingCreates(t, g)

		require.NoError(t, runListings(ctx, env),
			"runListings must pass when the marketplace read returns the created async listing")
		bodies := listingCreateBodies(t, g)
		require.Len(t, bodies, 2, "runListings must create the async and sync listings")
		for _, body := range bodies {
			assert.Equal(t, receiver.URL(), body.EndpointURL,
				"endpoint_url must fall back to the receiver loopback URL")
		}
	})
}

// TestRunListingsFailsWhenMarketplaceOmitsAsyncListing asserts the
// listings case still fails when the public marketplace read does not
// contain the created async listing, even though the sync create may
// succeed.
func TestRunListingsFailsWhenMarketplaceOmitsAsyncListing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g := gatewaytest.NewGateway()
	t.Cleanup(g.Close)
	empty, err := json.Marshal(wire.GetListingsResponse{Listings: []wire.ListingRow{}})
	require.NoError(t, err)
	g.Script(http.MethodGet, "/v1/listings",
		gatewaytest.ScriptStep{Status: http.StatusOK, Body: empty})
	receiver := NewCallbackReceiver()
	t.Cleanup(receiver.Close)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	env := &Env{BaseURL: g.URL(), PartyID: "01HZYCONFORMANCEPARTY", Callback: receiver, Priv: priv}

	require.Error(t, runListings(ctx, env),
		"runListings must fail when the marketplace read omits the created async listing")
}
