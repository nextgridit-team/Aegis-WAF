package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestCertificateRenewalSettings(t *testing.T) {
	t.Parallel()
	a, b, api, _, _ := captchaFixture(t)
	ctx := context.Background()
	var id, uploaded int64
	if err := a.db.QueryRow(ctx, `INSERT INTO certificates(name,origin,domains,not_before,not_after) VALUES('Renewal settings','acme','{renewal.test}',now()-interval '40 days',now()+interval '50 days') RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := a.db.QueryRow(ctx, `INSERT INTO certificates(name,origin,domains) VALUES('Uploaded','upload','{upload.test}') RETURNING id`).Scan(&uploaded); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/certificates/%d/renewal", id)
	unauthenticated := testAPI{t, &http.Client{}, api.base, ""}
	unauthenticated.call("PUT", path, map[string]any{"renew_before_days": 14}, 401)
	csrf := api.csrf
	api.csrf = ""
	api.call("PUT", path, map[string]any{"renew_before_days": 14}, 403)
	api.csrf = csrf
	for _, value := range []any{0, -1, 366, 1.5, "14"} {
		api.call("PUT", path, map[string]any{"renew_before_days": value}, 400)
	}
	api.call("PUT", fmt.Sprintf("/api/certificates/%d/renewal", uploaded), map[string]any{"renew_before_days": 14}, 409)
	api.call("PUT", "/api/certificates/999999/renewal", map[string]any{"renew_before_days": 14}, 404)
	// Audit failure must roll back the setting along with the configuration version.
	if _, err := a.db.Exec(ctx, "ALTER TABLE audit_events ADD CONSTRAINT test_renewal_audit CHECK(action<>'certificate.renewal.updated')"); err != nil {
		t.Fatal(err)
	}
	api.call("PUT", path, map[string]any{"renew_before_days": 14}, 503)
	var days *int
	if err := b.db.QueryRow(ctx, "SELECT renew_before_days FROM certificates WHERE id=$1", id).Scan(&days); err != nil || days != nil {
		t.Fatal("failed audit persisted renewal settings", days, err)
	}
	if _, err := a.db.Exec(ctx, "ALTER TABLE audit_events DROP CONSTRAINT test_renewal_audit"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{1, 14, 45, 365, nil} {
		api.call("PUT", path, map[string]any{"renew_before_days": value}, 200)
		var records []struct {
			ID      int64      `json:"id"`
			Days    *int       `json:"renew_before_days"`
			Expires time.Time  `json:"not_after"`
			Due     *time.Time `json:"renewal_due_at"`
			Source  *string    `json:"renewal_source"`
		}
		if err := json.Unmarshal(api.call("GET", "/api/certificates", nil, 200), &records); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, record := range records {
			if record.ID == uploaded && (record.Due != nil || record.Source != nil) {
				t.Fatal("uploaded certificate has an automatic renewal date or source")
			}
			if record.ID != id {
				continue
			}
			found = true
			window := 30
			if value != nil {
				if record.Days == nil || *record.Days != value.(int) {
					t.Fatal("setting not returned", record)
				}
				if value.(int) < 90 {
					window = value.(int)
				}
			} else if record.Days != nil {
				t.Fatal("automatic default was not restored")
			}
			if record.Due == nil || record.Expires.Sub(*record.Due) != time.Duration(window)*24*time.Hour {
				t.Fatal("incorrect renewal start time", record)
			}
			wantSource := "default"
			if value != nil {
				wantSource = "manual"
			}
			if record.Source == nil || *record.Source != wantSource {
				t.Fatalf("renewal source = %v, want %q", record.Source, wantSource)
			}
		}
		if !found {
			t.Fatal("certificate missing from inventory")
		}
	}
	var audits int
	if err := b.db.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action='certificate.renewal.updated'").Scan(&audits); err != nil || audits != 5 {
		t.Fatal("missing renewal audits", audits, err)
	}
	if agentScopeFor("PUT /api/certificates/{id}/renewal") != "certificates" {
		t.Fatal("incorrect agent scope")
	}
}

func TestCertificateRenewalSchedule(t *testing.T) {
	ctx := context.Background()
	cfg := testDB(t)
	a, b := newTestReplica(t, cfg), newTestReplica(t, cfg)
	for _, tc := range []struct {
		name                string
		days                any
		lifetime, remaining int
		due                 bool
	}{
		{"default before window", nil, 90, 31, false},
		{"default due", nil, 90, 29, true},
		{"default short lifetime", nil, 21, 8, false},
		{"default short due", nil, 21, 6, true},
		{"custom later", 7, 90, 20, false},
		{"custom due", 7, 90, 6, true},
		{"custom early", 45, 90, 40, true},
		{"custom before window", 45, 90, 46, false},
		{"oversized window fresh", 365, 90, 89, false},
		{"oversized window due", 365, 90, 29, true},
		{"equal lifetime fresh", 90, 90, 89, false},
		{"expired", 1, 90, -1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var id int64
			if err := a.db.QueryRow(ctx, `INSERT INTO certificates(name,origin,domains,renew_before_days,not_before,not_after) VALUES($1,'acme','{renewal.test}',$2,now()+($3::int-$4::int)*interval '1 day',now()+$3::int*interval '1 day') RETURNING id`, tc.name, tc.days, tc.remaining, tc.lifetime).Scan(&id); err != nil {
				t.Fatal(err)
			}
			a.schedule(ctx)
			b.schedule(ctx)
			var jobs int
			if err := a.db.QueryRow(ctx, "SELECT count(*) FROM jobs WHERE certificate_id=$1", id).Scan(&jobs); err != nil {
				t.Fatal(err)
			}
			want := 0
			if tc.due {
				want = 1
			}
			if jobs != want {
				t.Fatalf("queued %d jobs, want %d", jobs, want)
			}
		})
	}
	// Existing settings survive repeated schema initialization during replica startup.
	if err := a.initialize(ctx); err != nil {
		t.Fatal(err)
	}
	var kept int
	if err := a.db.QueryRow(ctx, "SELECT renew_before_days FROM certificates WHERE name='custom early'").Scan(&kept); err != nil || kept != 45 {
		t.Fatal("migration changed custom window", kept, err)
	}
}

// TestCertificateRenewalPlanPrefersEarliestSource covers the planned renewal
// time and source reported by GET /api/certificates: the default window, a CA
// ARI suggestion that comes earlier or later, and the manual window, with the
// earlier of the CA and manual times winning.
func TestCertificateRenewalPlanPrefersEarliestSource(t *testing.T) {
	t.Parallel()
	a, _, api, _, _ := captchaFixture(t)
	ctx := context.Background()
	var id int64
	if err := a.db.QueryRow(ctx, `INSERT INTO certificates(name,origin,domains,chain_pem,not_before,not_after) VALUES('ARI plan','acme','{plan.test}','chain',now()-interval '40 days',now()+interval '50 days') RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	read := func() (time.Time, string) {
		t.Helper()
		var records []struct {
			ID     int64      `json:"id"`
			Due    *time.Time `json:"renewal_due_at"`
			Source *string    `json:"renewal_source"`
		}
		if err := json.Unmarshal(api.call("GET", "/api/certificates", nil, 200), &records); err != nil {
			t.Fatal(err)
		}
		for _, record := range records {
			if record.ID != id {
				continue
			}
			if record.Due == nil || record.Source == nil {
				t.Fatalf("planned renewal or source missing: %+v", record)
			}
			return *record.Due, *record.Source
		}
		t.Fatal("certificate missing from inventory")
		return time.Time{}, ""
	}
	setARI := func(at time.Time) {
		t.Helper()
		if _, err := a.db.Exec(ctx, "UPDATE certificates SET ari_suggested_at=$2 WHERE id=$1", id, at); err != nil {
			t.Fatal(err)
		}
	}
	assertPlan := func(due time.Time, source, wantSource string, wantWait time.Duration) {
		t.Helper()
		if source != wantSource {
			t.Fatalf("renewal source = %q, want %q", source, wantSource)
		}
		if wait := time.Until(due); wait < wantWait-2*time.Hour || wait > wantWait+2*time.Hour {
			t.Fatalf("planned renewal in %s, want about %s", wait, wantWait)
		}
	}
	// Default: 90-day lifetime with a 30-day window starts 20 days from now.
	due, source := read()
	assertPlan(due, source, "default", 20*24*time.Hour)
	// An earlier CA suggestion wins.
	early := time.Now().UTC().Add(5 * 24 * time.Hour)
	setARI(early)
	due, source = read()
	assertPlan(due, source, "ca", 5*24*time.Hour)
	// A manual 14-day window starts 36 days from now, later than the suggestion.
	api.call("PUT", fmt.Sprintf("/api/certificates/%d/renewal", id), map[string]any{"renew_before_days": 14}, 200)
	due, source = read()
	assertPlan(due, source, "ca", 5*24*time.Hour)
	// A later CA suggestion loses to the manual window.
	setARI(time.Now().UTC().Add(40 * 24 * time.Hour))
	due, source = read()
	assertPlan(due, source, "manual", 36*24*time.Hour)
	// Back to the default window, which still beats a later suggestion.
	api.call("PUT", fmt.Sprintf("/api/certificates/%d/renewal", id), map[string]any{"renew_before_days": nil}, 200)
	due, source = read()
	assertPlan(due, source, "default", 20*24*time.Hour)
}
