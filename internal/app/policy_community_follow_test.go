package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	community "github.com/nextgridit-team/Aegis-WAF/rules/community"
)

type followRelease struct {
	manifest, archive []byte
	etag              string
}

func followFixture(t *testing.T, authority testReleaseAuthority, revision int, files map[string][]byte) *followRelease {
	t.Helper()
	names := []string{}
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	paths, contents := []string{}, [][]byte{}
	for _, name := range names {
		paths = append(paths, "rules/"+name)
		contents = append(contents, files[name])
	}
	ruleIDs := []string{}
	for _, name := range names {
		ruleIDs = append(ruleIDs, strings.TrimSuffix(name, ".json"))
	}
	if len(ruleIDs) > maxRulesPerSite {
		ruleIDs = ruleIDs[:maxRulesPerSite]
	}
	selection := &releaseSelection{Recommended: ruleIDs, Rationale: "Fixture release selects every packaged rule."}
	selectionRaw, e := json.Marshal(selection)
	if e != nil {
		t.Fatal(e)
	}
	paths = append(paths, selectionMemberName)
	contents = append(contents, selectionRaw)
	archive := testArchive(t, paths, contents, false)
	manifest := packageDescriptor(archive, len(files))
	manifest.SchemaVersion = 5
	manifest.Package.Path = "community-rules-v5.zip"
	manifest.Selection = selection
	manifest.Revision = revision
	// The official source only accepts signed releases, so fixtures emulate
	// the release workflow with a local certificate authority.
	manifest.Signature = authority.sign(t, archive, testOfficialSignerURI, time.Now())
	raw, _ := json.Marshal(manifest)
	return &followRelease{raw, archive, fmt.Sprintf("release-%d", revision)}
}

func readFollowingPolicy(ctx context.Context, t *testing.T, a *App, id int64) (policySpec, int64) {
	t.Helper()
	var raw []byte
	var revision int64
	var spec policySpec
	if e := a.db.QueryRow(ctx, "SELECT spec,revision FROM policies WHERE id=$1", id).Scan(&raw, &revision); e != nil {
		t.Fatal(e)
	}
	if e := json.Unmarshal(raw, &spec); e != nil {
		t.Fatal(e)
	}
	return spec, revision
}

func TestCommunityScheduledFollowEnforcement(t *testing.T) {
	a, b, api, site, _ := captchaFixture(t)
	ctx := context.Background()
	authority := newTestReleaseAuthority(t)
	useTestReleaseTrust(t, authority)
	manifest, all := communityFixture(t)
	legacyRaw, _ := community.Files.ReadFile("manifest.json")
	var legacy ruleManifest
	if e := json.Unmarshal(legacyRaw, &legacy); e != nil {
		t.Fatal(e)
	}
	old := map[string][]byte{}
	for _, item := range legacy.Rules {
		old[item.ID+".json"] = all[item.ID+".json"]
	}
	var release atomic.Pointer[followRelease]
	release.Store(followFixture(t, authority, manifest.Revision+1, old))
	a.feedHTTP = dnsTestTransport(func(r *http.Request) (*http.Response, error) {
		current := release.Load()
		raw := current.manifest
		if strings.HasSuffix(r.URL.Path, ".zip") {
			raw = current.archive
		}
		status := 200
		if r.Header.Get("If-None-Match") == current.etag && !strings.HasSuffix(r.URL.Path, ".zip") {
			status = 304
			raw = nil
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Etag": []string{current.etag}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})
	var feedID int64
	if e := a.db.QueryRow(ctx, "SELECT feed_id FROM built_in_rule_feeds WHERE key='aegis-community'").Scan(&feedID); e != nil {
		t.Fatal(e)
	}
	if _, e := a.syncFeedNow(ctx, feedID, "test-setup"); e != nil {
		t.Fatal(e)
	}
	var upstream string
	if e := a.db.QueryRow(ctx, "SELECT upstream FROM sites WHERE id=$1", site).Scan(&upstream); e != nil {
		t.Fatal(e)
	}
	var selected []int64
	rows, e := a.db.Query(ctx, "SELECT id FROM rule_catalog WHERE feed_id=$1 AND available ORDER BY id", feedID)
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var id int64
		if e = rows.Scan(&id); e != nil {
			t.Fatal(e)
		}
		selected = append(selected, id)
	}
	rows.Close()
	type target struct {
		name, mode, update, communityMode string
		enabled                           bool
		id, revision                      int64
	}
	targets := []target{
		{name: "block", mode: "block", update: "follow", enabled: true},
		{name: "observe", mode: "observe", update: "follow", enabled: true},
		{name: "off", mode: "off", update: "follow", enabled: true},
		{name: "community-observe", mode: "block", communityMode: "observe", update: "follow", enabled: true},
		{name: "disabled", mode: "block", update: "follow", enabled: false},
		{name: "pinned", mode: "block", update: "pinned", enabled: true},
	}
	for i := range targets {
		target := &targets[i]
		appID := mustID(t, api.call("POST", "/api/sites", map[string]any{"initial_policy_id": 0, "name": target.name, "hostnames": []string{target.name + ".test"}, "upstream": upstream, "enabled": true, "redirect_https": false}, 200))
		input := policyInput{Spec: policySpecInput{Name: target.name, Mode: target.mode, RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}, Community: &policyCommunityInput{Enabled: target.enabled, Mode: target.communityMode, UpdateMode: target.update, Selection: "all", RuleIDs: selected}}, Applications: []policyAssignment{{SiteID: appID, SourceCIDRs: []string{}}}}
		target.id = mustID(t, api.call("POST", "/api/policies", input, 200))
		target.revision = 1
	}
	probe := func(replica *App, host, path string, headers map[string]string) int {
		r := httptest.NewRequestWithContext(context.Background(), "GET", "http://"+host+".test"+path, nil)
		r.Header.Set("User-Agent", "browser")
		for key, value := range headers {
			r.Header.Set(key, value)
		}
		w := httptest.NewRecorder()
		replica.Public(w, r)
		return w.Code
	}
	for _, replica := range []*App{a, b} {
		if e := replica.refresh(ctx); e != nil {
			t.Fatal(e)
		}
		if got := probe(replica, "block", "/wp-content/upgrade/", nil); got != 200 {
			t.Fatal("pre-release control", got)
		}
	}
	// Update an existing rule, withdraw one, and add the five real guards together.
	var revised feedRuleFile
	if e := json.Unmarshal(all["node-brotli-request-guard.json"], &revised); e != nil {
		t.Fatal(e)
	}
	revised.Revision++
	revised.Description += " Fixture revision."
	all["node-brotli-request-guard.json"], _ = json.Marshal(revised)
	delete(all, "kev-gitlab-file-path-traversal.json")
	release.Store(followFixture(t, authority, manifest.Revision+2, all))
	if _, e := a.db.Exec(ctx, "UPDATE rule_feeds SET next_sync=now() WHERE id=$1", feedID); e != nil {
		t.Fatal(e)
	}
	// Only the real scheduler and snapshot refresh run after publication: no sync,
	// save, refresh-rule or activation API calls are involved in this transition.
	workerCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{}, 3)
	go func() { defer func() { done <- struct{}{} }(); a.FeedWorker(workerCtx) }()
	go func() { defer func() { done <- struct{}{} }(); a.Background(workerCtx) }()
	go func() { defer func() { done <- struct{}{} }(); b.Background(workerCtx) }()
	t.Cleanup(func() {
		cancel()
		for i := 0; i < 3; i++ {
			<-done
		}
	})
	deadline := time.Now().Add(45 * time.Second)
	for probe(a, "block", "/wp-content/upgrade/", nil) != 403 || probe(b, "block", "/wp-content/upgrade/", nil) != 403 {
		if time.Now().After(deadline) {
			var failure string
			a.db.QueryRow(ctx, "SELECT error FROM rule_feeds WHERE id=$1", feedID).Scan(&failure)
			t.Fatal("scheduled enforcement not reached", failure)
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, target := range targets {
		want := 200
		if target.name == "block" {
			want = 403
		}
		for _, replica := range []*App{a, b} {
			for _, path := range []string{"/wp-content/upgrade/", "/wp-content/uploads/wpcf7_uploads/123/file.phar", "/api/v4/projects/group%2Fproject/ci/lint", "/group/project/-/blob/main/file.org"} {
				if got := probe(replica, target.name, path, nil); got != want {
					t.Fatalf("%s %s: got %d want %d", target.name, path, got, want)
				}
			}
			if got := probe(replica, target.name, "/v2/users", map[string]string{"X-GPUStack-Real-IP": "127.0.0.1"}); got != want {
				t.Fatalf("%s GPUStack: %d", target.name, got)
			}
			if got := probe(replica, target.name, "/health", nil); got != 200 {
				t.Fatal("benign control blocked", got)
			}
		}
		spec, revision := readFollowingPolicy(ctx, t, a, target.id)
		adopted := target.update == "follow" && target.enabled
		wantCount := len(old)
		if adopted {
			wantCount = len(all)
		}
		if len(spec.Community.Rules) != wantCount || spec.Mode != target.mode || spec.Community.Enabled != target.enabled {
			t.Fatal("selection/mode changed incorrectly", target.name)
		}
		if adopted && revision != 2 || !adopted && revision != 1 {
			t.Fatal("unexpected policy revision", target.name, revision)
		}
		for _, rule := range spec.Community.Rules {
			if adopted && rule.Feed.EntryID == "node-brotli-request-guard" && rule.Feed.Revision != revised.Revision {
				t.Fatal("existing rule revision not adopted")
			}
			if adopted && rule.Feed.EntryID == "kev-gitlab-file-path-traversal" {
				t.Fatal("withdrawn rule still enabled")
			}
		}
	}
	var auditCount int
	if e := a.db.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action='policy.feed_updated'").Scan(&auditCount); e != nil {
		t.Fatal(e)
	}
	if auditCount < 4 {
		t.Fatal("missing automatic policy audit records", auditCount)
	}
	// The ETag/304 path is idempotent, and rollback freezes the chosen history.
	if _, e := a.syncFeedNow(ctx, feedID, "test"); e != nil {
		t.Fatal(e)
	}
	_, rev := readFollowingPolicy(ctx, t, a, targets[0].id)
	if rev != 2 {
		t.Fatal("304 duplicated history", rev)
	}
	api.call("POST", fmt.Sprintf("/api/policies/%d/rollback", targets[0].id), map[string]int64{"revision": rev, "target_revision": 1}, 200)
	if _, e := a.syncFeedNow(ctx, feedID, "test"); e != nil {
		t.Fatal(e)
	}
	rolled, _ := readFollowingPolicy(ctx, t, a, targets[0].id)
	if rolled.Community.UpdateMode != "pinned" || len(rolled.Community.Rules) != len(old) {
		t.Fatal("rollback was not pinned")
	}
	// A release with more active rules than the 100-rule limit: each following
	// policy keeps the rules it already has first and fills the remaining room
	// in feed order, so the release is accepted and no policy exceeds 100.
	existingEntries := []string{}
	for name := range all {
		existingEntries = append(existingEntries, strings.TrimSuffix(name, ".json"))
	}
	for n := 0; n < 2; n++ {
		clone := revised
		clone.ID = fmt.Sprintf("capacity-new-%d", n)
		clone.Revision = 1
		all[clone.ID+".json"], _ = json.Marshal(clone)
	}
	release.Store(followFixture(t, authority, manifest.Revision+3, all))
	if _, e := a.syncFeedNow(ctx, feedID, "test"); e != nil {
		t.Fatal("bounded automatic policy refused", e)
	}
	var stored int
	var failure string
	if e := a.db.QueryRow(ctx, "SELECT manifest_revision,error FROM rule_feeds WHERE id=$1", feedID).Scan(&stored, &failure); e != nil {
		t.Fatal(e)
	}
	if stored != manifest.Revision+3 || failure != "" {
		t.Fatal("bounded release did not publish the catalogue", stored, failure)
	}
	added := 0
	for _, target := range targets[1:4] {
		spec, rev := readFollowingPolicy(ctx, t, a, target.id)
		if rev != 3 || len(spec.Community.Rules) != 100 {
			t.Fatalf("bounded policy %s: rules=%d revision=%d, want 100 at revision 3", target.name, len(spec.Community.Rules), rev)
		}
		seen := map[string]bool{}
		for _, rule := range spec.Community.Rules {
			seen[rule.Feed.EntryID] = true
		}
		for _, entry := range existingEntries {
			if !seen[entry] {
				t.Fatalf("bounded policy %s dropped existing rule %s", target.name, entry)
			}
		}
		if seen["capacity-new-0"] {
			added++
		}
		if seen["capacity-new-1"] {
			t.Fatal("policy exceeded the 100-rule limit with a second new rule")
		}
	}
	if added < 1 {
		t.Fatal("remaining rule room was not filled in feed order")
	}
	api.call("DELETE", fmt.Sprintf("/api/rule-feeds/%d", feedID), nil, 200)
	for _, target := range targets {
		spec, _ := readFollowingPolicy(ctx, t, a, target.id)
		if spec.Community.UpdateMode != "pinned" || spec.Community.Enabled != target.enabled {
			t.Fatal("source removal did not pin existing selection", target.name)
		}
	}
	restored := mustID(t, api.call("POST", "/api/rule-feeds", map[string]any{"name": "Restored official feed", "url": communityFeedURL}, 201))
	var linked int64
	if e := a.db.QueryRow(ctx, "SELECT feed_id FROM built_in_rule_feeds WHERE key='aegis-community'").Scan(&linked); e != nil || linked != restored {
		t.Fatal("restored official source cannot be followed", linked, e)
	}
}

func TestCommunityFollowMigration(t *testing.T) {
	t.Parallel()
	a, _, api, site, _ := captchaFixture(t)
	ctx := context.Background()
	var baseline int64
	if e := a.db.QueryRow(ctx, "SELECT policy_id FROM built_in_policies WHERE key='baseline-protection'").Scan(&baseline); e != nil {
		t.Fatal(e)
	}
	spec, _ := readFollowingPolicy(ctx, t, a, baseline)
	ids := []int64{}
	rows, e := a.db.Query(ctx, "SELECT id FROM rule_catalog WHERE available ORDER BY id")
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var id int64
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			t.Fatal(e)
		}
		ids = append(ids, id)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		t.Fatal(e)
	}
	// A policy holding every active official rule, used as the migrated
	// complete-selection fixture.
	fullPolicy := mustID(t, api.call("POST", "/api/policies", policyInput{Spec: policySpecInput{Name: "Complete official selection", Mode: "observe", RequestsPerSecond: 20, Burst: 60, SiteRequestsPerSecond: 1000, SiteBurst: 2000, Groups: []policyGroupInput{}, Community: &policyCommunityInput{Enabled: true, RuleIDs: ids, UpdateMode: "pinned"}}, Applications: []policyAssignment{{SiteID: site, SourceCIDRs: []string{}}}}, 200))
	fullSpec, _ := readFollowingPolicy(ctx, t, a, fullPolicy)
	old := fullSpec.Community.Rules
	legacyRaw, _ := community.Files.ReadFile("manifest.json")
	var legacy ruleManifest
	if e := json.Unmarshal(legacyRaw, &legacy); e != nil {
		t.Fatal(e)
	}
	wanted := map[string]bool{}
	for _, entry := range legacy.Rules {
		wanted[entry.ID] = true
	}
	legacySelection := []policyRule{}
	for _, rule := range old {
		if wanted[rule.Feed.EntryID] {
			legacySelection = append(legacySelection, rule)
		}
	}
	for _, tc := range []struct {
		name             string
		rules            []policyRule
		disabled, scoped bool
		want             string
		wantSelection    string
	}{
		{"old full feed after download", old, false, false, "follow", "all"},
		{"frozen legacy full feed", legacySelection, false, false, "follow", "all"},
		{"disabled full feed", old, true, false, "follow", "all"},
		{"custom subset", old[:1], false, false, "pinned", ""},
		{"scoped full selection", old, false, true, "pinned", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := spec
			c := *spec.Community
			s.Community = &c
			c.UpdateMode = ""
			c.Selection = ""
			c.Rules = tc.rules
			c.Enabled = !tc.disabled
			s.Mode = "observe"
			if tc.scoped {
				s.Groups = []policyGroup{{Name: "Scoped", PathPrefix: "/private", Rules: old}}
			}
			raw, _ := json.Marshal(s)
			var id int64
			if e := a.db.QueryRow(ctx, "INSERT INTO policies(spec) VALUES($1) RETURNING id", raw).Scan(&id); e != nil {
				t.Fatal(e)
			}
			if e := a.change(ctx, func(tx pgx.Tx) error { return upgradeCommunityFollowing(ctx, tx) }); e != nil {
				t.Fatal(e)
			}
			got, rev := readFollowingPolicy(ctx, t, a, id)
			if got.Community.UpdateMode != tc.want || got.Community.Enabled == tc.disabled || got.Mode != "observe" || rev != 2 {
				t.Fatal("incorrect migration", got.Community.UpdateMode, rev)
			}
			if got.Community.Selection != tc.wantSelection {
				t.Fatalf("incorrect migrated selection: got %q want %q", got.Community.Selection, tc.wantSelection)
			}
			if e := a.initialize(ctx); e != nil {
				t.Fatal(e)
			}
			_, again := readFollowingPolicy(ctx, t, a, id)
			if again != rev {
				t.Fatal("migration repeated")
			}
		})
	}
	t.Run("baseline pre-follow policy keeps all available", func(t *testing.T) {
		s := spec
		c := *spec.Community
		s.Community = &c
		c.UpdateMode = ""
		c.Selection = ""
		c.Rules = old
		s.Mode = "observe"
		raw := retirementJSON(t, s)
		var id int64
		if e := a.db.QueryRow(ctx, "INSERT INTO policies(spec) VALUES($1) RETURNING id", raw).Scan(&id); e != nil {
			t.Fatal(e)
		}
		if _, e := a.db.Exec(ctx, "UPDATE built_in_policies SET policy_id=$1 WHERE key='baseline-protection-observe'", id); e != nil {
			t.Fatal(e)
		}
		if e := a.change(ctx, func(tx pgx.Tx) error { return upgradeCommunityFollowing(ctx, tx) }); e != nil {
			t.Fatal(e)
		}
		got, rev := readFollowingPolicy(ctx, t, a, id)
		if got.Community.UpdateMode != "follow" || got.Community.Selection != "all" || rev != 2 {
			t.Fatalf("baseline pre-follow migration: mode=%q selection=%q rev=%d", got.Community.UpdateMode, got.Community.Selection, rev)
		}
	})
	t.Run("following policy without selection migrates once", func(t *testing.T) {
		s := spec
		c := *spec.Community
		s.Community = &c
		c.UpdateMode = "follow"
		c.Selection = ""
		c.Rules = old
		s.Mode = "observe"
		raw := retirementJSON(t, s)
		if bytes.Contains(raw, []byte(`"selection"`)) {
			t.Fatal("fixture unexpectedly carries a stored selection")
		}
		var id int64
		if e := a.db.QueryRow(ctx, "INSERT INTO policies(spec) VALUES($1) RETURNING id", raw).Scan(&id); e != nil {
			t.Fatal(e)
		}
		explicit := spec
		ec := *spec.Community
		explicit.Community = &ec
		ec.UpdateMode = "follow"
		ec.Selection = "all"
		ec.Rules = old
		explicitRaw := retirementJSON(t, explicit)
		var explicitID int64
		if e := a.db.QueryRow(ctx, "INSERT INTO policies(spec) VALUES($1) RETURNING id", explicitRaw).Scan(&explicitID); e != nil {
			t.Fatal(e)
		}
		if e := a.change(ctx, func(tx pgx.Tx) error { return upgradeFollowSelection(ctx, tx) }); e != nil {
			t.Fatal(e)
		}
		got, rev := readFollowingPolicy(ctx, t, a, id)
		if got.Community.Selection != "all" || got.Community.UpdateMode != "follow" || rev != 2 {
			t.Fatalf("selection migration: mode=%q selection=%q rev=%d", got.Community.UpdateMode, got.Community.Selection, rev)
		}
		var migrated int
		if e := a.db.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action='policy.feed_selection_migrated' AND resource=$1", fmt.Sprintf("%d", id)).Scan(&migrated); e != nil || migrated != 1 {
			t.Fatalf("migration audit missing: count=%d err=%v", migrated, e)
		}
		kept, keptRev := readFollowingPolicy(ctx, t, a, explicitID)
		if kept.Community.Selection != "all" || keptRev != 1 {
			t.Fatalf("explicit all-available choice was migrated: selection=%q rev=%d", kept.Community.Selection, keptRev)
		}
		if e := a.change(ctx, func(tx pgx.Tx) error { return upgradeFollowSelection(ctx, tx) }); e != nil {
			t.Fatal(e)
		}
		_, again := readFollowingPolicy(ctx, t, a, id)
		if again != rev {
			t.Fatalf("selection migration repeated: rev=%d want %d", again, rev)
		}
		if e := a.db.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action='policy.feed_selection_migrated' AND resource=$1", fmt.Sprintf("%d", id)).Scan(&migrated); e != nil || migrated != 1 {
			t.Fatalf("repeated migration audit: count=%d err=%v", migrated, e)
		}
	})
}
