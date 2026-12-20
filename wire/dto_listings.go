package wire

// CreateListingRequest is the POST /v1/listings body enlisting a
// service or commodity in the marketplace.
type CreateListingRequest struct {
	// Name is the listing title shown to buyers.
	Name string `json:"name"`
	// Description is the optional marketplace detail.
	Description string `json:"description,omitempty"`
	// EndpointURL is where the buyer reaches the provider after
	// authorization.
	EndpointURL string `json:"endpoint_url"`
	// Price is the integer amount in IDR minor units; 0 marks a free
	// listing.
	Price int64 `json:"price"`
	// Invocation is optional: "webhook" or "commodity" (default).
	Invocation string `json:"invocation,omitempty"`
	// PriceScope is optional: "party" or "user" (default).
	PriceScope string `json:"price_scope,omitempty"`
	// Metering is optional: "gateway" (default) or "provider".
	Metering string `json:"metering,omitempty"`
	// Mode is "sync" or "async". It is required by the gateway for
	// invocation=webhook and rejected for commodity listings; the
	// gateway still accepts an omitted mode as async for v0.1.1
	// compatibility.
	Mode string `json:"mode,omitempty"`
}

// CreateListingResponse is the 200 body of POST /v1/listings matching
// {listing_id, state, mode, billing, period, quota}. quota is JSON
// null when the listing has no quota.
type CreateListingResponse struct {
	// ListingID is the id buyers reference at payment creation.
	ListingID string `json:"listing_id"`
	// State is the stored listing state ("active").
	State string `json:"state"`
	// Mode is the stored listing mode ("sync" or "async").
	Mode string `json:"mode"`
	// Billing is the stored billing mode.
	Billing string `json:"billing"`
	// Period is the stored billing period.
	Period string `json:"period"`
	// Quota is the stored quota; nil marshals JSON null when unset.
	Quota *int64 `json:"quota"`
}

// ListingRow is one row of GET /v1/listings. endpoint_url is omitted
// for invocation=webhook rows (the public read never exposes the
// provider's webhook endpoint); metering is always present.
type ListingRow struct {
	// ListingID is the listing's id.
	ListingID string `json:"listing_id"`
	// ProviderPartyID is the providing party.
	ProviderPartyID string `json:"provider_party_id"`
	// Name is the listing title.
	Name string `json:"name"`
	// Description is the detail for the marketplace read; omitted
	// when unset.
	Description string `json:"description,omitempty"`
	// EndpointURL is present for commodity listings and omitted for
	// invocation=webhook rows.
	EndpointURL string `json:"endpoint_url,omitempty"`
	// Price is the amount in IDR minor units.
	Price int64 `json:"price"`
	// Currency is the market currency ("IDR").
	Currency string `json:"currency"`
	// Invocation is "webhook" or "commodity".
	Invocation string `json:"invocation"`
	// PriceScope is "party" or "user".
	PriceScope string `json:"price_scope"`
	// Metering is "gateway" or "provider"; always emitted (legacy
	// rows read back as "gateway").
	Metering string `json:"metering"`
	// Mode is the listing mode ("sync" or "async").
	Mode string `json:"mode"`
	// Billing is the listing billing mode.
	Billing string `json:"billing"`
	// Period is the listing billing period.
	Period string `json:"period"`
	// Quota is the listing quota; nil marshals JSON null when unset.
	Quota *int64 `json:"quota"`
	// ProviderTier is the operator trust tier; omitted when unset.
	ProviderTier string `json:"provider_tier,omitempty"`
	// ProviderOrgName is the provider display name; omitted when
	// unset (absent whenever provider_tier is absent).
	ProviderOrgName string `json:"provider_org_name,omitempty"`
}

// GetListingsResponse is the 200 body of GET /v1/listings: active
// listings only.
type GetListingsResponse struct {
	// Listings are the active marketplace rows.
	Listings []ListingRow `json:"listings"`
}

// UpdateListingRequest is the PATCH /v1/listings/{id} body carrying
// exactly the six mutable keys. Nil pointers are omitted, so only
// explicitly set fields are sent. The gateway rejects unknown or
// non-mutable patch keys with 400 GW-PAY-006. mode is allowed only on
// webhook listings while state=paused, quota only on subscription
// listings with metering=gateway, and state is "active", "paused" or
// "retired"; a retired listing rejects every patch.
type UpdateListingRequest struct {
	// Description is the new marketplace detail.
	Description *string `json:"description,omitempty"`
	// EndpointURL is the new provider endpoint.
	EndpointURL *string `json:"endpoint_url,omitempty"`
	// Price is the new price in IDR minor units.
	Price *int64 `json:"price,omitempty"`
	// Mode is the new webhook mode ("sync" or "async"); allowed
	// only while state=paused.
	Mode *string `json:"mode,omitempty"`
	// Quota is the new quota; allowed only on subscription listings
	// with metering=gateway.
	Quota *int64 `json:"quota,omitempty"`
	// State is the new listing state ("active", "paused" or
	// "retired").
	State *string `json:"state,omitempty"`
}

// OwnerListing is one owner-view row of GET /v1/listings/mine
// including pending_deliveries. billing, period and quota are
// nullable.
type OwnerListing struct {
	// ListingID is the listing's id.
	ListingID string `json:"listing_id"`
	// ProviderPartyID is the providing party.
	ProviderPartyID string `json:"provider_party_id"`
	// Name is the listing title.
	Name string `json:"name"`
	// Description is the listing detail; omitted when unset.
	Description string `json:"description,omitempty"`
	// EndpointURL is the provider endpoint; omitted when unset.
	EndpointURL string `json:"endpoint_url,omitempty"`
	// Price is the amount in IDR minor units.
	Price int64 `json:"price"`
	// Currency is the market currency ("IDR").
	Currency string `json:"currency"`
	// State is "active", "paused" or "retired".
	State string `json:"state"`
	// Invocation is "webhook" or "commodity".
	Invocation string `json:"invocation"`
	// PriceScope is "party" or "user".
	PriceScope string `json:"price_scope"`
	// Metering is "gateway" or "provider".
	Metering string `json:"metering"`
	// Mode is the listing mode ("sync" or "async").
	Mode string `json:"mode"`
	// Billing is the billing mode; nil marshals JSON null.
	Billing *string `json:"billing"`
	// Period is the billing period; nil marshals JSON null.
	Period *string `json:"period"`
	// Quota is the listing quota; nil marshals JSON null.
	Quota *int64 `json:"quota"`
	// PendingDeliveries counts outstanding webhook deliveries.
	PendingDeliveries int `json:"pending_deliveries"`
}

// GetMyListingsResponse is the 200 body of GET /v1/listings/mine.
type GetMyListingsResponse struct {
	// Listings are the caller's owner-view listings.
	Listings []OwnerListing `json:"listings"`
}

// UpdateListingResponse is the 200 body of PATCH
// /v1/listings/{id}: the owner view without billing, period, quota or
// pending_deliveries.
type UpdateListingResponse struct {
	// ListingID is the listing's id.
	ListingID string `json:"listing_id"`
	// ProviderPartyID is the providing party.
	ProviderPartyID string `json:"provider_party_id"`
	// Name is the listing title.
	Name string `json:"name"`
	// Description is the listing detail; omitted when unset.
	Description string `json:"description,omitempty"`
	// EndpointURL is the provider endpoint; omitted when unset.
	EndpointURL string `json:"endpoint_url,omitempty"`
	// Price is the amount in IDR minor units.
	Price int64 `json:"price"`
	// Currency is the market currency ("IDR").
	Currency string `json:"currency"`
	// State is "active", "paused" or "retired".
	State string `json:"state"`
	// Invocation is "webhook" or "commodity".
	Invocation string `json:"invocation"`
	// PriceScope is "party" or "user".
	PriceScope string `json:"price_scope"`
	// Metering is "gateway" or "provider".
	Metering string `json:"metering"`
	// Mode is the listing mode ("sync" or "async").
	Mode string `json:"mode"`
}
