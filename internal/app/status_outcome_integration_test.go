package app

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// outcomeRecord is the part of one request record the shared status
// classifier reads. Every surface that lists requests carries the same
// fields, so one recorded request shows the same outcome everywhere.
type outcomeRecord struct {
	ID         int64             `json:"id"`
	Peer       string            `json:"peer"`
	Blocked    bool              `json:"blocked"`
	Status     int               `json:"status"`
	Observed   bool              `json:"observed"`
	Signals    []string          `json:"signals"`
	RuleResult []json.RawMessage `json:"rule_results"`
}

// findOutcomeRecord returns the record of one peer in a decoded list.
func findOutcomeRecord(t *testing.T, where string, records []outcomeRecord, peer string) outcomeRecord {
	t.Helper()
	for _, record := range records {
		if record.Peer == peer {
			return record
		}
	}
	t.Fatalf("%s: no record for %s", where, peer)
	return outcomeRecord{}
}

// TestStatusOutcomeObservedAcrossSurfacesIntegration pins that every surface
// that draws a request outcome receives the same would-block classification.
// Dashboard recent requests, the regional recent list, the Live event tail,
// the access-log listing and one request's detail all carry `observed`
// computed by liveObservedSQL, beside the matched signals and rule results
// the shared classifier also reads.
func TestStatusOutcomeObservedAcrossSurfacesIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "status outcome observed integration password")
	site := liveSummarySite(t, c, "Shop", "shop.example.com")
	now := time.Now()
	base := accessEvent{site: site, at: now, method: "GET", status: 200, pathClass: "/", host: "shop.example.com",
		country: "US", regionCode: "NH", regionName: "New Hampshire", responseSource: "upstream"}
	plain := base
	plain.peer = "203.0.113.70"
	watched := base
	watched.peer = "203.0.113.71"
	watched.signals = []string{"automation_user_agent"}
	watched.network = networkAccessResult{Decision: "geo_block", Mode: "observe", WouldBlock: true}
	flagged := base
	flagged.peer = "203.0.113.72"
	flagged.signals = []string{"automation_user_agent"}
	if e := a.storeAccessBatch(ctx, []accessEvent{plain, watched, flagged}); e != nil {
		t.Fatal(e)
	}
	wantSurfaces := []struct {
		name  string
		query string
		list  func(body []byte) []outcomeRecord
	}{
		{"dashboard recent", fmt.Sprintf("/api/dashboard?site_id=%d", site), func(body []byte) []outcomeRecord {
			var report struct {
				Recent []outcomeRecord `json:"recent"`
			}
			mustDecode(t, body, &report)
			return report.Recent
		}},
		{"regional recent", fmt.Sprintf("/api/dashboard/regions?country=US&region=NH&site_id=%d", site), func(body []byte) []outcomeRecord {
			var report struct {
				Recent []outcomeRecord `json:"recent"`
			}
			mustDecode(t, body, &report)
			return report.Recent
		}},
		{"live events", fmt.Sprintf("/api/live-traffic?site_id=%d", site), func(body []byte) []outcomeRecord {
			var feed struct {
				Events []outcomeRecord `json:"events"`
			}
			mustDecode(t, body, &feed)
			return feed.Events
		}},
		{"access-log rows", fmt.Sprintf("/api/access-logs?site_id=%d", site), func(body []byte) []outcomeRecord {
			var page struct {
				Rows []outcomeRecord `json:"rows"`
			}
			mustDecode(t, body, &page)
			return page.Rows
		}},
	}
	var listed []outcomeRecord
	for _, surface := range wantSurfaces {
		records := surface.list(c.call("GET", surface.query, nil, 200))
		if surface.name == "access-log rows" {
			listed = records
		}
		for _, want := range []struct {
			peer     string
			observed bool
			signals  int
		}{
			{"203.0.113.70", false, 0},
			{"203.0.113.71", true, 1},
			{"203.0.113.72", false, 1},
		} {
			got := findOutcomeRecord(t, surface.name, records, want.peer)
			if got.Observed != want.observed {
				t.Errorf("%s: %s observed = %v, want %v", surface.name, want.peer, got.Observed, want.observed)
			}
			if len(got.Signals) != want.signals {
				t.Errorf("%s: %s signals = %v, want %d entries", surface.name, want.peer, got.Signals, want.signals)
			}
		}
	}
	// The request detail of the same record carries the same flag.
	watchedID := findOutcomeRecord(t, "access-log rows", listed, "203.0.113.71").ID
	if watchedID == 0 {
		t.Fatal("access-log row id missing")
	}
	var detail struct {
		Event outcomeRecord `json:"event"`
	}
	mustDecode(t, c.call("GET", fmt.Sprintf("/api/access-logs/%d", watchedID), nil, 200), &detail)
	if !detail.Event.Observed || len(detail.Event.Signals) != 1 {
		t.Errorf("request detail event = %+v, want observed with one signal", detail.Event)
	}
}

// mustDecode decodes one response body into target.
func mustDecode(t *testing.T, body []byte, target any) {
	t.Helper()
	if e := json.Unmarshal(body, target); e != nil {
		t.Fatal(e)
	}
}
