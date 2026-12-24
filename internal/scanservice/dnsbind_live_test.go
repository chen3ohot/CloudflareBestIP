package scanservice

import (
	"context"
	"os"
	"testing"
)

// TestVerifyEdgeCandidateLive checks the real edge verification logic against
// a handful of addresses. Skipped unless RUN_DNSBIND_LIVE=1.
func TestVerifyEdgeCandidateLive(t *testing.T) {
	if os.Getenv("RUN_DNSBIND_LIVE") != "1" {
		t.Skip("set RUN_DNSBIND_LIVE=1 to run live verification")
	}
	cfg := dnsBindConfig{
		VerifyHost: "hk3.qier.tech",
		VerifyPath: "/xh",
	}

	cases := []struct {
		ip    string
		port  int
		valid bool
	}{
		{"192.0.2.1", 443, false}, // documentation range, must never pass
		{"256.256.256.256", 443, false},
	}

	for _, tc := range cases {
		ok, note := verifyEdgeCandidate(context.Background(), tc.ip, tc.port, cfg)
		t.Logf("%s:%d -> ok=%v (%s)", tc.ip, tc.port, ok, note)
		if ok != tc.valid {
			t.Errorf("%s: got ok=%v want %v (%s)", tc.ip, ok, tc.valid, note)
		}
	}
}
