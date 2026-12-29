package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// scopingView reads the stored policy view from the policy list.
func scopingView(t *testing.T, api testAPI, id int64) policyView {
	t.Helper()
	var stored []policyView
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &stored); e != nil {
		t.Fatal(e)
	}
	for _, view := range stored {
		if view.ID == id {
			return view
		}
	}
	t.Fatal("policy missing from the list", id)
	return policyView{}
}

// scopingWriteFromView rebuilds a writable policy body from the stored view
// the way real API clients do: views carry expanded rule records while writes
// take rule identifiers, so groups and community selections are translated.
// Extra keys in community override the read-back values.
func scopingWriteFromView(t *testing.T, api testAPI, id int64, community map[string]any) map[string]any {
	t.Helper()
	view := scopingView(t, api, id)
	raw, e := json.Marshal(view.Spec)
	if e != nil {
		t.Fatal(e)
	}
	spec := map[string]any{}
	if e = json.Unmarshal(raw, &spec); e != nil {
		t.Fatal(e)
	}
	groups := []map[string]any{}
	for _, g := range view.Spec.Groups {
		ids := []int64{}
		for _, r := range g.Rules {
			ids = append(ids, r.RuleID)
		}
		groups = append(groups, map[string]any{"name": g.Name, "path_prefix": g.PathPrefix, "methods": g.Methods, "rule_ids": ids})
	}
	spec["groups"] = groups
	selection := map[string]any{}
	if view.Spec.Community != nil {
		ids := []int64{}
		for _, r := range view.Spec.Community.Rules {
			ids = append(ids, r.RuleID)
		}
		selection = map[string]any{"enabled": view.Spec.Community.Enabled, "mode": view.Spec.Community.Mode, "update_mode": view.Spec.Community.UpdateMode, "rule_ids": ids}
	}
	for key, value := range community {
		selection[key] = value
	}
	spec["community_mitigations"] = selection
	return map[string]any{"spec": spec, "revision": view.Revision, "applications": view.Applications}
}

// scopingCommunity read-back returns the selected rule identifiers plus the
// raw community_mitigations object of the stored policy.
func scopingCommunity(t *testing.T, api testAPI, id int64) ([]int64, map[string]any) {
	t.Helper()
	view := scopingView(t, api, id)
	raw, e := json.Marshal(view.Spec.Community)
	if e != nil {
		t.Fatal(e)
	}
	community := map[string]any{}
	if e = json.Unmarshal(raw, &community); e != nil {
		t.Fatal(e)
	}
	ids := []int64{}
	for _, r := range view.Spec.Community.Rules {
		ids = append(ids, r.RuleID)
	}
	return ids, community
}

func scopingHasID(ids []int64, want int64) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

// Technology-scoped catalogue guards enforce only on policies that select the
// guarded technology; unscoped catalogue rules enforce as before.
func TestCommunityTechnologyScoping(t *testing.T) {
	t.Parallel()
	a, b, api, site, _ := captchaFixture(t)
	ctx := context.Background()
	ids := []int64{}
	rows, e := a.db.Query(ctx, "SELECT id FROM rule_catalog ORDER BY id")
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var id int64
		if e := rows.Scan(&id); e != nil {
			rows.Close()
			t.Fatal(e)
		}
		ids = append(ids, id)
	}
	rows.Close()
	p := policyInput{Spec: policySpecInput{Name: "Technology scoped community", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}, Community: &policyCommunityInput{Enabled: true, RuleIDs: ids}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	id := mustID(t, api.call("POST", "/api/policies", p, 200))
	path := fmt.Sprintf("/api/policies/%d", id)
	check := func(node, php int) {
		t.Helper()
		for _, replica := range []*App{a, b} {
			if e := replica.refresh(ctx); e != nil {
				t.Fatal(e)
			}
			for _, test := range []struct {
				key, value string
				want       int
			}{{"Content-Encoding", "br", node}, {"Content-Type", "multipart/form-data; boundary=test", php}} {
				r := httptest.NewRequestWithContext(ctx, "GET", "http://bot.test/", nil)
				r.Header.Set("User-Agent", "browser")
				r.Header.Set(test.key, test.value)
				w := httptest.NewRecorder()
				replica.Public(w, r)
				if w.Code != test.want {
					t.Fatalf("%s: got %d want %d", test.key, w.Code, test.want)
				}
			}
		}
	}
	// Without a technology selection both technology-scoped guards observe.
	check(200, 200)
	// Selecting the guarded technology restores enforcement for that guard.
	api.call("PUT", path, scopingWriteFromView(t, api, id, map[string]any{"technologies": []string{"php"}}), 200)
	check(200, 403)
	api.call("PUT", path, scopingWriteFromView(t, api, id, map[string]any{"technologies": []string{"php", "nodejs"}}), 200)
	check(403, 403)
	// Technology labels are validated like other selections.
	api.call("PUT", path, scopingWriteFromView(t, api, id, map[string]any{"technologies": []string{"php", ""}}), 400)
	api.call("PUT", path, scopingWriteFromView(t, api, id, map[string]any{"technologies": []string{"php", "php"}}), 400)
	check(403, 403)
}

// A fresh install must accept benign multipart uploads on Baseline: the PHP
// multipart guard is technology-scoped and Baseline selects no technology.
func TestBaselineMultipartAllowed(t *testing.T) {
	t.Parallel()
	a, b, api, _, _ := captchaFixture(t)
	ctx := context.Background()
	var baseline int64
	if e := a.db.QueryRow(ctx, "SELECT policy_id FROM built_in_policies WHERE key='baseline-protection'").Scan(&baseline); e != nil {
		t.Fatal(e)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, e := io.WriteString(w, "ok"); e != nil {
			t.Errorf("fixture write failed: %v", e)
		}
	}))
	t.Cleanup(up.Close)
	site := mustID(t, api.call("POST", "/api/sites", map[string]any{"name": "Baseline uploads", "hostnames": []string{"uploads.test"}, "upstream": up.URL, "enabled": true, "redirect_https": false, "initial_policy_id": baseline}, 200))
	if site == 0 {
		t.Fatal("site was not created")
	}
	var body bytes.Buffer
	body.WriteString("--aegisBoundary\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"photo.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n\x1a\n")
	body.WriteString("\r\n--aegisBoundary--\r\n")
	for _, replica := range []*App{a, b} {
		if e := replica.refresh(ctx); e != nil {
			t.Fatal(e)
		}
		r := httptest.NewRequestWithContext(ctx, "POST", "http://uploads.test/upload", strings.NewReader(body.String()))
		r.Header.Set("Content-Type", "multipart/form-data; boundary=aegisBoundary")
		r.Header.Set("User-Agent", "browser")
		w := httptest.NewRecorder()
		replica.Public(w, r)
		if w.Code != 200 {
			t.Fatalf("baseline site rejected a benign PNG multipart upload: got %d", w.Code)
		}
	}
}

// Follow-mode operators may deselect individual official rules; the write
// takes effect immediately, survives the next official sync and is reported
// in the sync summary instead of being silently resurrected.
func TestCommunityFollowDeselection(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	ctx := context.Background()
	ids := []int64{}
	rows, e := a.db.Query(ctx, "SELECT id FROM rule_catalog ORDER BY id")
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var id int64
		if e := rows.Scan(&id); e != nil {
			rows.Close()
			t.Fatal(e)
		}
		ids = append(ids, id)
	}
	rows.Close()
	var phpID int64
	if e = a.db.QueryRow(ctx, "SELECT id FROM rule_catalog WHERE entry_id='php-multipart-request-guard'").Scan(&phpID); e != nil {
		t.Fatal(e)
	}
	var feedID int64
	if e = a.db.QueryRow(ctx, "SELECT feed_id FROM built_in_rule_feeds WHERE key='aegis-community'").Scan(&feedID); e != nil {
		t.Fatal(e)
	}
	keep := []int64{}
	for _, id := range ids {
		if id != phpID {
			keep = append(keep, id)
		}
	}
	p := policyInput{Spec: policySpecInput{Name: "Follow deselection", Mode: "block", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}, Community: &policyCommunityInput{Enabled: true, RuleIDs: keep, UpdateMode: "follow"}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}
	id := mustID(t, api.call("POST", "/api/policies", p, 200))
	path := fmt.Sprintf("/api/policies/%d", id)
	// The deselected rule stays out of the policy and is recorded as such.
	selected, community := scopingCommunity(t, api, id)
	if scopingHasID(selected, phpID) {
		t.Fatal("follow mode resurrected a deselected mitigation")
	}
	deselected := []int64{}
	if raw, ok := community["deselected"].([]any); ok {
		for _, entry := range raw {
			if value, ok := entry.(float64); ok {
				deselected = append(deselected, int64(value))
			}
		}
	}
	if len(deselected) != 1 || deselected[0] != phpID {
		t.Fatal("deselection was not recorded", deselected)
	}
	// The official sync keeps the deselection and reports it in its summary.
	authority := newTestReleaseAuthority(t)
	useTestReleaseTrust(t, authority)
	archive, e := os.ReadFile("../../rules/community/community-rules-v5.zip")
	if e != nil {
		t.Fatal(e)
	}
	manifestRaw, e := os.ReadFile("../../rules/community/release-v5.json")
	if e != nil {
		t.Fatal(e)
	}
	var descriptor map[string]any
	if e = json.Unmarshal(manifestRaw, &descriptor); e != nil {
		t.Fatal(e)
	}
	// Serve a signed next release of the same bundle, the way the release
	// workflow publishes one: same archive, revision moved forward.
	revision, ok := descriptor["revision"].(float64)
	if !ok {
		t.Fatal("release descriptor revision must be a number")
	}
	descriptor["revision"] = revision + 1
	descriptor["signature"] = authority.sign(t, archive, testOfficialSignerURI, time.Now())
	descriptorRaw, e := json.Marshal(descriptor)
	if e != nil {
		t.Fatal(e)
	}
	a.feedHTTP = dnsTestTransport(func(r *http.Request) (*http.Response, error) {
		body := archive
		if strings.HasSuffix(r.URL.Path, "release-v5.json") {
			body = descriptorRaw
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})
	var synced map[string]any
	if e = json.Unmarshal(api.call("POST", fmt.Sprintf("/api/rule-feeds/%d/sync", feedID), map[string]any{}, 200), &synced); e != nil {
		t.Fatal(e)
	}
	value, ok := synced["rules_deselected"].(float64)
	if !ok || value != 1 {
		t.Fatal("sync summary must report the standing deselection", synced)
	}
	selected, _ = scopingCommunity(t, api, id)
	if scopingHasID(selected, phpID) {
		t.Fatal("official sync resurrected a deselected mitigation")
	}
	// Re-selecting the rule clears the recorded deselection.
	api.call("PUT", path, scopingWriteFromView(t, api, id, map[string]any{"rule_ids": ids}), 200)
	selected, community = scopingCommunity(t, api, id)
	if !scopingHasID(selected, phpID) {
		t.Fatal("re-selected mitigation missing from the policy")
	}
	if raw, ok := community["deselected"].([]any); ok && len(raw) > 0 {
		t.Fatal("re-selection did not clear the recorded deselection", raw)
	}
}
