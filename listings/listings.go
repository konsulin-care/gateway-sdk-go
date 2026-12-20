package listings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/konsulin-care/gateway-sdk-go/client"
	"github.com/konsulin-care/gateway-sdk-go/wire"
)

// Client routes the marketplace listing endpoints (SDK-API-001,
// SDK-API-002): every method executes through the injected
// *client.Client with the route's auth class — Create, Get, ListMine,
// and Update are signed by the client's party signer (AuthParty); List
// is sent unauthenticated (AuthPublic).
type Client struct {
	cli *client.Client
}

// New binds the listing routes to a configured client.
// Parameters: cli is the configured client used by Create and List
// (must be non-nil).
// Returns: the routes Client, or an error on a nil client. Never
// panics.
func New(cli *client.Client) (*Client, error) {
	if cli == nil {
		return nil, errors.New("listings: nil client")
	}
	return &Client{cli: cli}, nil
}

// Create enlists a service or commodity in the marketplace at POST
// /v1/listings (SDK-API-001): the request is signed by the client's
// party signer (AuthParty), carries an Idempotency-Key (an idempotent
// create, SDK-CLIENT-002), and the 200 body decodes into the created
// listing id and state.
// Parameters: ctx is the call context; req is the listing to enlist —
// name, endpoint URL, price, and the optional invocation, price scope,
// and metering discriminators.
// Returns: the decoded CreateListingResponse, or an error — a gateway
// failure surfaces as *wire.Error (SDK-CLIENT-003). Never panics.
func (c *Client) Create(ctx context.Context, req wire.CreateListingRequest) (*wire.CreateListingResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("listings: create: request JSON: %w", err)
	}
	resp, err := c.cli.Do(ctx, client.Request{
		Method:     http.MethodPost,
		Path:       "/v1/listings",
		Body:       body,
		Auth:       wire.AuthParty,
		Idempotent: true,
	})
	if err != nil {
		return nil, err
	}
	var out wire.CreateListingResponse
	if err := client.DecodeInto(resp, &out); err != nil {
		return nil, fmt.Errorf("listings: create: %w", err)
	}
	return &out, nil
}

// List fetches the active marketplace listings at GET /v1/listings
// (SDK-API-001) with the route's public auth class — no Authorization
// header is sent and, as a read, no Idempotency-Key. Every decoded row
// carries metering ("gateway" or "provider"); endpoint_url is present
// for commodity rows and omitted for invocation=webhook rows — the
// public read never exposes a provider endpoint.
// Parameters: ctx is the call context; opts are the optional GWP-005
// filters (WithName, WithProviderPartyID, WithInvocation) encoded as
// query parameters — with no options no query string is sent.
// Returns: the decoded GetListingsResponse (active listings only), or
// an error — a gateway failure surfaces as *wire.Error
// (SDK-CLIENT-003). Never panics.
func (c *Client) List(ctx context.Context, opts ...ListOption) (*wire.GetListingsResponse, error) {
	req := client.Request{
		Method: http.MethodGet,
		Path:   "/v1/listings",
		Auth:   wire.AuthPublic,
	}
	if len(opts) > 0 {
		q := make(url.Values, len(opts))
		for _, opt := range opts {
			if opt != nil {
				opt(q)
			}
		}
		req.Query = q
	}
	resp, err := c.cli.Do(ctx, req)
	if err != nil {
		return nil, err
	}
	var out wire.GetListingsResponse
	if err := client.DecodeInto(resp, &out); err != nil {
		return nil, fmt.Errorf("listings: list: %w", err)
	}
	return &out, nil
}

// Get fetches one owner listing at GET /v1/listings/{id} (SDK-API-001):
// the request is signed by the client's party signer (AuthParty), the
// id is path-escaped, and — as a read — no Idempotency-Key is sent. An
// unknown listing or a non-owner caller surfaces the gateway's 404
// GW-PAY-005 as *wire.Error (SDK-CLIENT-003).
// Parameters: ctx is the call context; id is the listing id to fetch.
// Returns: the decoded OwnerListing, or an error. Never panics.
func (c *Client) Get(ctx context.Context, id string) (*wire.OwnerListing, error) {
	resp, err := c.cli.Do(ctx, client.Request{
		Method: http.MethodGet,
		Path:   "/v1/listings/" + url.PathEscape(id),
		Auth:   wire.AuthParty,
	})
	if err != nil {
		return nil, err
	}
	var out wire.OwnerListing
	if err := client.DecodeInto(resp, &out); err != nil {
		return nil, fmt.Errorf("listings: get: %w", err)
	}
	return &out, nil
}

// Update patches one owner listing at PATCH /v1/listings/{id}
// (SDK-API-001): the request is signed by the client's party signer
// (AuthParty), carries an Idempotency-Key, the id is path-escaped, and
// only the six mutable pointer fields set in req are marshalled (nil
// pointers are omitted). A gateway failure surfaces as *wire.Error
// (SDK-CLIENT-003).
// Parameters: ctx is the call context; id is the listing id to patch;
// req holds the mutable fields to change.
// Returns: the decoded UpdateListingResponse, or an error. Never panics.
func (c *Client) Update(ctx context.Context, id string, req wire.UpdateListingRequest) (*wire.UpdateListingResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("listings: update: request JSON: %w", err)
	}
	resp, err := c.cli.Do(ctx, client.Request{
		Method:     http.MethodPatch,
		Path:       "/v1/listings/" + url.PathEscape(id),
		Body:       body,
		Auth:       wire.AuthParty,
		Idempotent: true,
	})
	if err != nil {
		return nil, err
	}
	var out wire.UpdateListingResponse
	if err := client.DecodeInto(resp, &out); err != nil {
		return nil, fmt.Errorf("listings: update: %w", err)
	}
	return &out, nil
}

// ListMine fetches every listing owned by the caller, in every state, at
// GET /v1/listings/mine (SDK-API-001): the request is signed by the
// client's party signer (AuthParty) and — as a read — sends no
// Idempotency-Key. Optional opts narrow the result; an option with an
// empty value sets no query parameter.
// Parameters: ctx is the call context; opts are the optional owner-read
// filters (WithMineName).
// Returns: the decoded GetMyListingsResponse, or an error — a gateway
// failure surfaces as *wire.Error (SDK-CLIENT-003). Never panics.
func (c *Client) ListMine(ctx context.Context, opts ...MineOption) (*wire.GetMyListingsResponse, error) {
	req := client.Request{
		Method: http.MethodGet,
		Path:   "/v1/listings/mine",
		Auth:   wire.AuthParty,
	}
	if len(opts) > 0 {
		q := make(url.Values, len(opts))
		for _, opt := range opts {
			if opt != nil {
				opt(q)
			}
		}
		req.Query = q
	}
	resp, err := c.cli.Do(ctx, req)
	if err != nil {
		return nil, err
	}
	var out wire.GetMyListingsResponse
	if err := client.DecodeInto(resp, &out); err != nil {
		return nil, fmt.Errorf("listings: list mine: %w", err)
	}
	return &out, nil
}
