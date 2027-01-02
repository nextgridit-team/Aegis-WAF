package app

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// BenchmarkActiveAttackerGroupAction measures the per-request overlay lookup
// with the largest allowed group action active: 16 addresses on one
// application, matching the 16-address per-action cap (#1432).
func BenchmarkActiveAttackerGroupAction(b *testing.B) {
	addresses := make([]netip.Addr, attackerGroupMaxAddresses)
	for i := range addresses {
		addresses[i] = netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", 10+i))
	}
	if len(addresses) != 16 {
		b.Fatalf("fixture has %d addresses, want 16", len(addresses))
	}
	now := time.Now()
	actions := []compiledAttackerGroupAction{{ID: 1, Action: attackerGroupActionBlock, ExpiresAt: now.Add(time.Hour), Addresses: addresses}}
	target := addresses[len(addresses)-1]
	if activeAttackerGroupAction(actions, attackerGroupActionBlock, target, now) == nil {
		b.Fatal("fixture action did not match its last address")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if activeAttackerGroupAction(actions, attackerGroupActionBlock, target, now) == nil {
			b.Fatal("lookup stopped matching")
		}
	}
}
