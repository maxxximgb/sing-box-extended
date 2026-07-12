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

// TestRouteAction_QUICFakeKeysAccepted proves the strict rule-action decoder
// accepts the four quic_fake route-action keys the client emits for a
// fake-Initial desync profile. This is exactly the parse that failed with
// "quic_fake unknown field" before the fork regained the fake-Initial method.
func TestRouteAction_QUICFakeKeysAccepted(t *testing.T) {
	data := []byte(`{"action":"route","outbound":"desync-out","quic_fake":true,"quic_fake_sni":"www.google.com","quic_fake_ttl":5,"quic_fake_count":2}`)
	var action RuleAction
	if err := json.Unmarshal(data, &action); err != nil {
		t.Fatalf("valid quic_fake keys rejected by strict parser: %v", err)
	}
	if !action.RouteOptions.QuicFake {
		t.Fatal("quic_fake not parsed")
	}
	if action.RouteOptions.QuicFakeSNI != "www.google.com" {
		t.Fatalf("quic_fake_sni = %q, want www.google.com", action.RouteOptions.QuicFakeSNI)
	}
	if action.RouteOptions.QuicFakeTTL != 5 {
		t.Fatalf("quic_fake_ttl = %d, want 5", action.RouteOptions.QuicFakeTTL)
	}
	if action.RouteOptions.QuicFakeCount != 2 {
		t.Fatalf("quic_fake_count = %d, want 2", action.RouteOptions.QuicFakeCount)
	}
}

// TestRouteOptions_QUICFakeFragmentMutuallyExclusive proves a route-options action
// carrying both quic_fake and quic_fragment is rejected with the documented error.
func TestRouteOptions_QUICFakeFragmentMutuallyExclusive(t *testing.T) {
	data := []byte(`{"action":"route-options","quic_fake":true,"quic_fragment":true}`)
	var action RuleAction
	err := json.Unmarshal(data, &action)
	if err == nil {
		t.Fatal("quic_fake + quic_fragment accepted together; must be mutually exclusive")
	}
	if got := err.Error(); !contains(got, "mutually exclusive") {
		t.Fatalf("error = %q, want it to mention mutual exclusivity", got)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
