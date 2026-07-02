package option

import (
	"testing"

	"github.com/sagernet/sing/common/json"
)

// TestRouteAction_QUICFragmentKeysAccepted proves the strict rule-action decoder
// (badjson.UnmarshallExcluded -> DisallowUnknownFields, the same path a full
// config takes) accepts the three quic_fragment route-action keys and parses them
// onto the route options.
func TestRouteAction_QUICFragmentKeysAccepted(t *testing.T) {
	data := []byte(`{"action":"route","outbound":"desync-out","quic_fragment":true,"quic_fragment_count":2,"quic_fragment_reorder":true}`)
	var action RuleAction
	if err := json.Unmarshal(data, &action); err != nil {
		t.Fatalf("valid quic_fragment keys rejected by strict parser: %v", err)
	}
	if !action.RouteOptions.QuicFragment {
		t.Fatal("quic_fragment not parsed")
	}
	if action.RouteOptions.QuicFragmentCount != 2 {
		t.Fatalf("quic_fragment_count = %d, want 2", action.RouteOptions.QuicFragmentCount)
	}
	if !action.RouteOptions.QuicFragmentReorder {
		t.Fatal("quic_fragment_reorder not parsed")
	}
}

// TestRouteAction_BogusKeyRejected proves the strict parser rejects an unknown
// quic_* key, so a typo does not silently disable fragmentation.
func TestRouteAction_BogusKeyRejected(t *testing.T) {
	data := []byte(`{"action":"route","outbound":"desync-out","quic_frobnicate":true}`)
	var action RuleAction
	if err := json.Unmarshal(data, &action); err == nil {
		t.Fatal("bogus quic_frobnicate key accepted; strict parser must reject unknown keys")
	}
}
