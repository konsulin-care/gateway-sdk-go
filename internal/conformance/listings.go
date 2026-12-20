package conformance

import (
	"context"
	"errors"
	"fmt"

	"github.com/konsulin-care/gateway-sdk-go/wire"
)

// conformanceSyncListingName is the QC-chain sync listing's marketplace
// title; the gateway resolves a synchronous webhook's service field
// against listing names, so it doubles as the sync listing's service
// name.
const conformanceSyncListingName = "conformance-free-listing-sync"

// runListings creates the primary free async webhook listing the
// payment step purchases and the async webhooks step invokes, verifies
// the created listing appears in the public marketplace read, then
// creates a second free webhook listing in sync mode at the same
// callback URL and threads both listing ids and service names into env.
func runListings(ctx context.Context, env *Env) error {
	lc, err := listingsClient(env, "listings")
	if err != nil {
		return err
	}
	endpointURL := env.callbackURL()
	created, err := lc.Create(ctx, wire.CreateListingRequest{
		Name: conformanceListingName, EndpointURL: endpointURL, Price: 0,
		Invocation: "webhook", Mode: "async",
	})
	if err != nil {
		return named("listings: create", err)
	}
	if created.ListingID == "" {
		return errors.New("conformance: listings: async create returned no listing id")
	}
	rows, err := lc.List(ctx)
	if err != nil {
		return named("listings: list", err)
	}
	found := false
	for _, row := range rows.Listings {
		if row.ListingID == created.ListingID {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("conformance: listings: created listing %q not in the marketplace read", created.ListingID)
	}
	syncCreated, err := lc.Create(ctx, wire.CreateListingRequest{
		Name: conformanceSyncListingName, EndpointURL: endpointURL, Price: 0,
		Invocation: "webhook", Mode: "sync",
	})
	if err != nil {
		return named("listings: create sync", err)
	}
	if syncCreated.ListingID == "" {
		return errors.New("conformance: listings: sync create returned no listing id")
	}
	env.ListingID = created.ListingID
	env.ListingService = conformanceListingName
	env.SyncListingID = syncCreated.ListingID
	env.SyncListingService = conformanceSyncListingName
	return nil
}
