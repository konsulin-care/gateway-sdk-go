package verify_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/konsulin-care/gateway-sdk-go/verify"
	"github.com/konsulin-care/gateway-sdk-go/wire"
)

// TestDeliveryModeSyncAndAsync asserts delivery tokens carrying mode "sync"
// or "async" verify and surface the mode claim.
func TestDeliveryModeSyncAndAsync(t *testing.T) {
	env := newPerKindEnv(t, perKindSelf)
	body := []byte(`{"mode":1}`)
	for _, mode := range []string{"sync", "async"} {
		t.Run(mode, func(t *testing.T) {
			c := deliveryClaims(env.now, perKindSelf, string(body))
			c["mode"] = mode
			tok := env.mint(t, wire.TypDelivery, c)
			got, err := env.v.Verify(context.Background(), tok, wire.TypDelivery, body)
			require.NoError(t, err)
			assert.Equal(t, mode, got.Mode)
		})
	}
}

// TestDeliveryModeAbsentAllowed asserts a delivery token without a mode claim
// still verifies with an empty Mode.
func TestDeliveryModeAbsentAllowed(t *testing.T) {
	env := newPerKindEnv(t, perKindSelf)
	body := []byte(`{"mode":2}`)
	tok := env.mint(t, wire.TypDelivery, deliveryClaims(env.now, perKindSelf, string(body)))
	got, err := env.v.Verify(context.Background(), tok, wire.TypDelivery, body)
	require.NoError(t, err)
	assert.Empty(t, got.Mode)
}

// TestDeliveryModeInvalidDenies asserts an invalid or non-string delivery
// mode fails closed with ErrClaims.
func TestDeliveryModeInvalidDenies(t *testing.T) {
	env := newPerKindEnv(t, perKindSelf)
	body := []byte(`{"mode":3}`)
	cases := map[string]any{
		"unknown string": "batch",
		"empty string":   "",
		"number":         1,
		"null":           nil,
		"object":         map[string]any{"value": "sync"},
	}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			c := deliveryClaims(env.now, perKindSelf, string(body))
			c["mode"] = value
			tok := env.mint(t, wire.TypDelivery, c)
			_, err := env.v.Verify(context.Background(), tok, wire.TypDelivery, body)
			require.Error(t, err)
			assert.ErrorIs(t, err, verify.ErrClaims)
		})
	}
}

// TestEventModeIgnored asserts an event token carrying mode is accepted
// without delivery-mode enforcement.
func TestEventModeIgnored(t *testing.T) {
	env := newPerKindEnv(t, perKindSelf)
	body := []byte(`{"mode":4}`)
	c := eventClaims(env.now, perKindSelf, string(body), wire.PurposeServiceResult)
	c["mode"] = "nonsense"
	tok := env.mint(t, wire.TypEvent, c)
	_, err := env.v.Verify(context.Background(), tok, wire.TypEvent, body)
	require.NoError(t, err)
}
