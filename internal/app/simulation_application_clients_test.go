package app

import (
	"context"
	"encoding/json"
	"testing"
)

// impactClientSample is one sampled access-log row an affected-client test
// stores for an impact fixture: its optional retained-evidence id and path,
// the recorded client address and whether the request was blocked.
type impactClientSample struct {
	evidenceID string
	path       string
	peer       string
	blocked    bool
}

// insertImpactClientSample stores one sampled access-log row with retained
// path evidence when the sample carries an evidence id.
func insertImpactClientSample(t *testing.T, f *impactFixture, sample impactClientSample) {
	t.Helper()
	ctx := context.Background()
	if sample.evidenceID != "" {
		evidence := TrafficEvidence{SchemaVersion: 1, Facts: map[string]Fact{factKey("path", ""): {State: "present", Values: []string{sample.path}}}}
		raw, e := json.Marshal(evidence)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.a.db.Exec(ctx, "INSERT INTO traffic_evidence(id,at,site_id,expires_at,data) VALUES($1,now(),$2,now()+interval '1 hour',$3)", sample.evidenceID, f.site, raw); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := f.a.db.Exec(ctx, "INSERT INTO access_logs(at,site_id,method,status,duration_ms,peer,blocked,event_id) VALUES(now(),$1,'GET',200,0,$2,$3,$4)", f.site, sample.peer, sample.blocked, sample.evidenceID); e != nil {
		t.Fatal(e)
	}
}

// applicationWireClients reads the three affected-client counts of one
// per-application report entry from its JSON form, so the public field names
// and zero values are pinned beside the request counts.
func applicationWireClients(t *testing.T, entry simulationApplicationTraffic) (sampled, blocked, unblocked int) {
	t.Helper()
	raw, e := json.Marshal(entry)
	if e != nil {
		t.Fatal(e)
	}
	var wire map[string]json.RawMessage
	if e = json.Unmarshal(raw, &wire); e != nil {
		t.Fatal(e)
	}
	read := func(name string) int {
		value, ok := wire[name]
		if !ok {
			t.Fatalf("application entry misses %q: %s", name, raw)
		}
		var n int
		if e := json.Unmarshal(value, &n); e != nil {
			t.Fatalf("application field %q: %v", name, e)
		}
		return n
	}
	return read("sampled_clients"), read("newly_blocked_clients"), read("newly_unblocked_clients")
}

// TestSimulationRuleImpactMultiClientWindow pins the affected-client counts for
// one application whose sampled window holds several distinct clients: a client
// counts once however many requests it sent, and only a client with a request
// the candidate newly blocks or unblocks counts in the matching change count.
func TestSimulationRuleImpactMultiClientWindow(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx := context.Background()
	// Two requests from one newly blocked client, one from a second.
	insertImpactClientSample(t, f, impactClientSample{evidenceID: "clients-block-a1", path: "/private/key", peer: "198.51.100.1"})
	insertImpactClientSample(t, f, impactClientSample{evidenceID: "clients-block-a2", path: "/private/key", peer: "198.51.100.1"})
	insertImpactClientSample(t, f, impactClientSample{evidenceID: "clients-block-b", path: "/private/key", peer: "198.51.100.2"})
	// A previously blocked request the candidate allows, and an unchanged one.
	insertImpactClientSample(t, f, impactClientSample{evidenceID: "clients-unblock-c", path: "/", peer: "198.51.100.3", blocked: true})
	insertImpactClientSample(t, f, impactClientSample{evidenceID: "clients-allow-d", path: "/", peer: "198.51.100.4"})
	// An unjudgeable row still covers one recorded peer; the count follows the
	// recorded peer values, as the live traffic summary's distinct clients do.
	insertImpactClientSample(t, f, impactClientSample{peer: "198.51.100.5"})
	summary, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, impactActivate(f))
	if e != nil {
		t.Fatal(e)
	}
	if summary.Sampled != 6 || summary.Judged != 5 || summary.Unknown != 1 || summary.NewlyBlocked != 3 || summary.NewlyUnblocked != 1 {
		t.Fatalf("sample summary = %+v", summary)
	}
	if len(summary.Applications) != 1 {
		t.Fatalf("applications = %+v", summary.Applications)
	}
	entry := summary.Applications[0]
	if entry.SiteID != f.site || entry.Sampled != 6 || entry.Judged != 5 || entry.NewlyBlocked != 3 || entry.NewlyUnblocked != 1 || entry.Unknown != 1 {
		t.Fatalf("application entry = %+v", entry)
	}
	sampledClients, blockedClients, unblockedClients := applicationWireClients(t, entry)
	if sampledClients != 5 || blockedClients != 2 || unblockedClients != 1 {
		t.Fatalf("application client counts = %d sampled, %d newly blocked, %d newly unblocked; want 5, 2, 1", sampledClients, blockedClients, unblockedClients)
	}
}

// TestSimulationRuleImpactSingleClientWindow pins a window whose requests all
// come from one client: one client was newly blocked and none newly unblocked.
func TestSimulationRuleImpactSingleClientWindow(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx := context.Background()
	insertImpactClientSample(t, f, impactClientSample{evidenceID: "clients-single-block", path: "/private/key", peer: "198.51.100.10"})
	insertImpactClientSample(t, f, impactClientSample{evidenceID: "clients-single-allow", path: "/", peer: "198.51.100.10"})
	summary, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, impactActivate(f))
	if e != nil {
		t.Fatal(e)
	}
	if summary.Sampled != 2 || summary.Judged != 2 || summary.NewlyBlocked != 1 || summary.NewlyUnblocked != 0 {
		t.Fatalf("sample summary = %+v", summary)
	}
	if len(summary.Applications) != 1 {
		t.Fatalf("applications = %+v", summary.Applications)
	}
	entry := summary.Applications[0]
	sampledClients, blockedClients, unblockedClients := applicationWireClients(t, entry)
	if sampledClients != 1 || blockedClients != 1 || unblockedClients != 0 {
		t.Fatalf("application client counts = %d sampled, %d newly blocked, %d newly unblocked; want 1, 1, 0", sampledClients, blockedClients, unblockedClients)
	}
}

// TestSimulationRuleImpactNoSampledClientWindow pins a window with no sampled
// requests: the candidate-changed application still reports zero client counts.
func TestSimulationRuleImpactNoSampledClientWindow(t *testing.T) {
	t.Parallel()
	f := newImpactFixture(t)
	ctx := context.Background()
	summary, e := f.a.simulateRuleImpact(ctx, f.principal, f.mux, impactActivate(f))
	if e != nil {
		t.Fatal(e)
	}
	if summary.Sampled != 0 || summary.Judged != 0 {
		t.Fatalf("sample summary = %+v", summary)
	}
	if len(summary.Applications) != 1 {
		t.Fatalf("applications = %+v", summary.Applications)
	}
	entry := summary.Applications[0]
	sampledClients, blockedClients, unblockedClients := applicationWireClients(t, entry)
	if sampledClients != 0 || blockedClients != 0 || unblockedClients != 0 {
		t.Fatalf("application client counts = %d sampled, %d newly blocked, %d newly unblocked; want 0, 0, 0", sampledClients, blockedClients, unblockedClients)
	}
}
