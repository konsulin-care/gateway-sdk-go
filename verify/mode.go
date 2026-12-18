package verify

import (
	"fmt"

	"github.com/konsulin-care/gateway-sdk-go/wire"
)

// deliveryModes are the delivery mode values a ks-delivery+jwt token may
// carry in its mode claim.
var deliveryModes = []string{"sync", "async"}

// checkMode enforces the delivery mode claim on ks-delivery+jwt tokens: when
// mode is present it must be a JSON string equal to "sync" or "async",
// otherwise verification fails closed with ErrClaims. Absence stays allowed
// for older gateways. Event tokens are not subject to delivery-mode
// enforcement; any mode claim they carry is ignored.
//
// Parameters: raw is the decoded claims; typ is the token kind.
// Returns: nil when the mode is acceptable, else an error carrying ErrClaims.
func checkMode(raw rawClaims, typ string) error {
	if typ != wire.TypDelivery {
		return nil
	}
	value, present := raw["mode"]
	if !present {
		return nil
	}
	mode, ok := raw.str("mode")
	if !ok {
		return fmt.Errorf("verify: %w: mode claim is not a string: %s", ErrClaims, value)
	}
	for _, allowed := range deliveryModes {
		if mode == allowed {
			return nil
		}
	}
	return fmt.Errorf("verify: %w: mode %q is not sync or async", ErrClaims, mode)
}
