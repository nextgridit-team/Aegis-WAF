package app

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestLiveBlockReasonListHasATypeForEveryReason(t *testing.T) {
	known := map[string]bool{}
	for _, entry := range liveBlockReasonTypeList() {
		if entry.Key == "" || entry.Type == "" {
			t.Fatalf("incomplete reason type entry: %+v", entry)
		}
		if known[entry.Key] {
			t.Fatalf("duplicate reason key %q", entry.Key)
		}
		known[entry.Key] = true
		if got := liveBlockTypeForReason(entry.Key); got != entry.Type {
			t.Fatalf("reason %q type = %q, want %q", entry.Key, got, entry.Type)
		}
	}
	managed := false
	for _, step := range liveBlockReasonSteps() {
		if step.Key == "managed:*" {
			managed = true
			continue
		}
		if !known[step.Key] {
			t.Errorf("SQL reason %q has no type in the server list", step.Key)
		}
	}
	if !managed {
		t.Fatal("managed-rule branch missing from the reason classifier")
	}
	for _, reason := range []string{"", "unknown", "managed:999", "network:unknown"} {
		if got := liveBlockTypeForReason(reason); got != liveBlockTypeOther {
			t.Errorf("unknown reason %q type = %q, want %q", reason, got, liveBlockTypeOther)
		}
	}
	if liveBlockTypeForReason("application_auth") != liveBlockTypeLogin {
		t.Fatal("login protection must keep its own type")
	}
	if liveBlockTypeForReason("temporary_block") != liveBlockTypeTemp {
		t.Fatal("temporary block must keep its own type")
	}
}

func TestLiveClipTextBoundsAndCleansRecordedValues(t *testing.T) {
	long := "a\n\tb " + strings.Repeat("é", 140)
	got := liveClipText(long, 20)
	if utf8.RuneCountInString(got) > 20 || strings.ContainsAny(got, "\n\t") || !strings.Contains(got, "a b") {
		t.Fatalf("clipped value = %q", got)
	}
	if got := liveClipText(string([]byte{0xff, 'a'}), 10); !strings.Contains(got, "a") {
		t.Fatalf("invalid UTF-8 was not cleaned: %q", got)
	}
}

func liveDetailEvent(site int64, at time.Time, peer string, blocked bool, mutate func(*accessEvent)) accessEvent {
	e := accessEvent{site: site, at: at, method: "GET", status: 403, peer: peer, blocked: blocked,
		pathClass: "/", responseSource: "waf", signals: []string{}}
	if mutate != nil {
		mutate(&e)
	}
	return e
}

func liveDetailReport(t *testing.T, c testAPI, path string) liveApplicationDetail {
	t.Helper()
	var detail liveApplicationDetail
	if e := json.Unmarshal(c.call("GET", path, nil, 200), &detail); e != nil {
		t.Fatalf("%s: %v", path, e)
	}
	return detail
}

func TestLiveApplicationDetailBreakdownIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "live detail breakdown password")
	site := createStatusSite(t, a, "Detail App", true)
	for _, object := range []struct{ name, value string }{
		{"Office VPN", "203.0.113.42"},
		{"<b>Bad & \"name\"</b>", "203.0.113.10"},
		{"Home NAS", "192.168.1.54"},
	} {
		if _, e := a.db.Exec(ctx, `INSERT INTO address_objects(name,value) VALUES($1,$2)`, object.name, object.value); e != nil {
			t.Fatal(e)
		}
	}
	at := time.Now()
	batch := make([]accessEvent, 0, 73)
	seq := 0
	add := func(peer string, blocked bool, mutate func(*accessEvent)) {
		seq++
		batch = append(batch, liveDetailEvent(site, at.Add(time.Duration(seq)*time.Millisecond), peer, blocked, mutate))
	}
	for range 44 {
		add("203.0.113.42", true, func(e *accessEvent) {
			e.responseSource = "application_auth"
			e.status = 401
			e.method = "POST"
			e.pathClass = "/login"
			e.signals = []string{"application_auth"}
		})
	}
	for range 6 {
		add("203.0.113.42", true, func(e *accessEvent) {
			e.managed = managedSignatureResult{Mode: "block", RuleIDs: []int{942100, 949110}}
			e.signals = []string{"managed_signature"}
			e.method = "POST"
			e.pathClass = "/search"
		})
	}
	for range 12 {
		add("198.51.100.17", true, func(e *accessEvent) {
			e.managed = managedSignatureResult{Mode: "block", RuleIDs: []int{942100, 949110}}
			e.signals = []string{"managed_signature"}
			e.method = "POST"
			e.pathClass = "/search"
		})
	}
	for range 3 {
		add("198.51.100.17", true, func(e *accessEvent) {
			e.managed = managedSignatureResult{Mode: "block", RuleIDs: []int{913100}}
			e.signals = []string{"managed_signature"}
			e.pathClass = "/.env"
		})
	}
	for range 5 {
		add("203.0.113.10", true, func(e *accessEvent) {
			e.managed = managedSignatureResult{Mode: "block", RuleIDs: []int{913100}}
			e.signals = []string{"managed_signature"}
			e.pathClass = "/.env"
		})
	}
	// One recorded row carries long and markup-like values; they must come
	// back bounded and remain plain text values.
	add("203.0.113.10", true, func(e *accessEvent) {
		e.managed = managedSignatureResult{Mode: "block", RuleIDs: []int{913100}}
		e.signals = []string{"managed_signature"}
		e.method = `<img src=x onerror=alert(1)>`
		e.pathClass = "/<svg/onload=alert(1)>" + strings.Repeat("x", 200)
	})
	// An Observe-only match is recorded but not refused, so it is not part of
	// the blocked breakdown or its newest-list.
	add("198.51.100.17", false, func(e *accessEvent) {
		e.status = 200
		e.managed = managedSignatureResult{Mode: "observe", RuleIDs: []int{942100, 949110}}
		e.signals = []string{"managed_signature"}
		e.method = "GET"
		e.pathClass = "/observed-only"
	})
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	detail := liveDetailReport(t, c, "/api/live-traffic/applications/"+intString(site))
	if detail.SiteID != site || detail.At.IsZero() || detail.WindowSeconds != 60 {
		t.Fatalf("detail envelope: %+v", detail)
	}
	if detail.Blocked != 71 || detail.Stopped != 71 || detail.LANBlocked != 0 || detail.InternetBlocked != 71 {
		t.Fatalf("detail totals: %+v", detail)
	}
	wantTypes := []liveBlockTypeCount{{"Login guessing", 44}, {"SQL injection", 18}, {"Scanner probes", 9}}
	if len(detail.Types) != 3 || detail.Types[0] != wantTypes[0] || detail.Types[1] != wantTypes[1] || detail.Types[2] != wantTypes[2] {
		t.Fatalf("type breakdown: %+v", detail.Types)
	}
	if sumBlockTypes(detail.Types) != detail.Blocked {
		t.Fatalf("type counts do not sum to blocked: %+v", detail.Types)
	}
	if len(detail.Sources) != 3 {
		t.Fatalf("source breakdown: %+v", detail.Sources)
	}
	first, second, other := detail.Sources[0], detail.Sources[1], detail.Sources[2]
	if first.Address != "203.0.113.42" || first.Count != 50 || len(first.Names) != 1 || first.Names[0] != "Office VPN" || first.LAN || first.Other {
		t.Fatalf("first source: %+v", first)
	}
	if second.Address != "198.51.100.17" || second.Count != 15 || second.Other {
		t.Fatalf("second source: %+v", second)
	}
	if !other.Other || other.Count != 6 || other.Address != "" {
		t.Fatalf("remaining sources: %+v", other)
	}
	if sumBlockSources(detail.Sources) != detail.Blocked {
		t.Fatalf("source counts do not sum to blocked: %+v", detail.Sources)
	}
	if len(detail.Recent) != 5 {
		t.Fatalf("newest blocked requests: %+v", detail.Recent)
	}
	newest := detail.Recent[0]
	if newest.Type != liveBlockTypeScan || newest.Address != "203.0.113.10" || newest.At.IsZero() {
		t.Fatalf("newest row: %+v", newest)
	}
	if utf8.RuneCountInString(newest.Method) > liveDetailMethodLimit || !strings.Contains(newest.Method, "<img") {
		t.Fatalf("hostile method was not kept as bounded text: %q", newest.Method)
	}
	if utf8.RuneCountInString(newest.PathClass) > liveDetailPathLimit || !strings.Contains(newest.PathClass, "<svg") {
		t.Fatalf("hostile path was not kept as bounded text: %q", newest.PathClass)
	}
	if len(newest.Names) != 1 || !strings.Contains(newest.Names[0], "<b>Bad") {
		t.Fatalf("address name was not kept as bounded text: %+v", newest.Names)
	}
	for _, row := range detail.Recent {
		if row.PathClass == "/observed-only" || row.Method == "GET" && row.PathClass == "/observed-only" {
			t.Fatalf("Observe-only row leaked into the list: %+v", detail.Recent)
		}
	}
	internet := liveDetailReport(t, c, "/api/live-traffic/applications/"+intString(site)+"?source=internet")
	if internet.Blocked != 71 || len(internet.Types) != 3 || internet.Types[0] != wantTypes[0] {
		t.Fatalf("internet filter changed totals: %+v", internet)
	}
	lan := liveDetailReport(t, c, "/api/live-traffic/applications/"+intString(site)+"?source=lan")
	if lan.Blocked != 0 || len(lan.Types) != 0 || len(lan.Sources) != 0 || len(lan.Recent) != 0 {
		t.Fatalf("LAN filter must be empty for this application: %+v", lan)
	}
	c.call("GET", "/api/live-traffic/applications/"+intString(site)+"?source=elsewhere", nil, 400)
	c.call("GET", "/api/live-traffic/applications/999999", nil, 404)
}

func TestLiveApplicationDetailReasonsAndLANIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "live detail reasons password")
	site := createStatusSite(t, a, "Reason Site", true)
	if _, e := a.db.Exec(ctx, `INSERT INTO address_objects(name,value) VALUES('Home NAS','192.168.1.54')`); e != nil {
		t.Fatal(e)
	}
	type reasonCase struct {
		reason string
		typ    string
		mutate func(*accessEvent)
	}
	cases := []reasonCase{
		{"application_auth", liveBlockTypeLogin, func(e *accessEvent) {
			e.responseSource = "application_auth"
			e.status = 401
			e.signals = []string{"application_auth"}
		}},
		{"temporary_block", liveBlockTypeTemp, func(e *accessEvent) {
			e.signals = []string{"temporary_block"}
		}},
		{"network:geo_block", liveBlockTypeGeo, func(e *accessEvent) { e.network = networkAccessResult{Decision: "geo_block", Blocked: true} }},
		{"network:cidr_block", liveBlockTypeACL, func(e *accessEvent) { e.network = networkAccessResult{Decision: "cidr_block", Blocked: true} }},
		{"managed:942", liveBlockTypeSQL, func(e *accessEvent) {
			e.managed = managedSignatureResult{Mode: "block", RuleIDs: []int{942100, 949110}}
		}},
		{"managed:941", liveBlockTypeXSS, func(e *accessEvent) { e.managed = managedSignatureResult{Mode: "block", RuleIDs: []int{941100}} }},
		{"managed:932", liveBlockTypeRCE, func(e *accessEvent) { e.managed = managedSignatureResult{Mode: "block", RuleIDs: []int{932100}} }},
		{"managed:930", liveBlockTypeFile, func(e *accessEvent) { e.managed = managedSignatureResult{Mode: "block", RuleIDs: []int{930100}} }},
		{"managed:913", liveBlockTypeScan, func(e *accessEvent) { e.managed = managedSignatureResult{Mode: "block", RuleIDs: []int{913100}} }},
		{"managed:920", liveBlockTypeHTTP, func(e *accessEvent) { e.managed = managedSignatureResult{Mode: "block", RuleIDs: []int{920420}} }},
		{"protection:risk", liveBlockTypeRisk, func(e *accessEvent) { e.status = 429; e.signals = []string{"risk_block"} }},
		{"protection:rate", liveBlockTypeRate, func(e *accessEvent) { e.status = 429; e.signals = []string{"client_rate"} }},
		{"protection:bot", liveBlockTypeBot, func(e *accessEvent) { e.signals = []string{"bot_suspicion_blocked"} }},
		{"rule:custom", liveBlockTypeRule, func(e *accessEvent) { e.results = []RuleResult{{RuleID: 12, Action: "block", Result: "matched"}} }},
		{"policy:method", liveBlockTypeHTTP, func(e *accessEvent) { e.signals = []string{"method_not_allowed"} }},
		{"policy:query", liveBlockTypeHTTP, func(e *accessEvent) { e.signals = []string{"unparseable_query"} }},
		{"api:contract", liveBlockTypeAPI, func(e *accessEvent) { e.signals = []string{"api_contract_violation"} }},
		{"other", liveBlockTypeOther, func(e *accessEvent) { e.status = 403 }},
		// A recorded would-block decision from an Observe policy is not an
		// enforced country block.
		{"other", liveBlockTypeOther, func(e *accessEvent) { e.network = networkAccessResult{Decision: "geo_block", WouldBlock: true} }},
	}
	batch := make([]accessEvent, 0, len(cases))
	for n, tc := range cases {
		batch = append(batch, liveDetailEvent(site, time.Now().Add(time.Duration(n)*time.Millisecond), "198.51.100.30", true, tc.mutate))
	}
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	rows, e := a.db.Query(ctx, `SELECT `+liveBlockReasonSQL("l")+` FROM access_logs l WHERE l.site_id=$1 ORDER BY l.id`, site)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	index := 0
	for rows.Next() {
		var reason string
		if e = rows.Scan(&reason); e != nil {
			t.Fatal(e)
		}
		if index >= len(cases) {
			t.Fatal("more rows than reason cases")
		}
		if reason != cases[index].reason {
			t.Errorf("case %d reason = %q, want %q", index, reason, cases[index].reason)
		}
		if got := liveBlockTypeForReason(reason); got != cases[index].typ {
			t.Errorf("case %d type = %q, want %q", index, got, cases[index].typ)
		}
		index++
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	if index != len(cases) {
		t.Fatalf("scanned %d reason rows, want %d", index, len(cases))
	}

	lanSite := createStatusSite(t, a, "LAN Site", true)
	lanBatch := make([]accessEvent, 0, 5)
	for n := range 5 {
		lanBatch = append(lanBatch, liveDetailEvent(lanSite, time.Now().Add(time.Duration(n)*time.Millisecond), "192.168.1.54", true, func(e *accessEvent) {
			e.managed = managedSignatureResult{Mode: "block", RuleIDs: []int{941100}}
			e.signals = []string{"managed_signature"}
			e.method = "POST"
			e.pathClass = "/Sessions/Playing"
		}))
	}
	if e = a.storeAccessBatch(ctx, lanBatch); e != nil {
		t.Fatal(e)
	}
	detail := liveDetailReport(t, c, "/api/live-traffic/applications/"+intString(lanSite))
	if detail.Blocked != 5 || detail.Stopped != 5 || detail.LANBlocked != 5 || detail.InternetBlocked != 0 {
		t.Fatalf("LAN totals: %+v", detail)
	}
	if len(detail.Types) != 1 || detail.Types[0] != (liveBlockTypeCount{liveBlockTypeXSS, 5}) {
		t.Fatalf("LAN types: %+v", detail.Types)
	}
	if len(detail.Sources) != 1 || detail.Sources[0].Address != "192.168.1.54" || !detail.Sources[0].LAN ||
		detail.Sources[0].Count != 5 || len(detail.Sources[0].Names) != 1 || detail.Sources[0].Names[0] != "Home NAS" {
		t.Fatalf("LAN sources: %+v", detail.Sources)
	}
	if len(detail.Recent) != 5 || !detail.Recent[0].LAN || detail.Recent[0].Type != liveBlockTypeXSS {
		t.Fatalf("LAN recent rows: %+v", detail.Recent)
	}
	if hidden := liveDetailReport(t, c, "/api/live-traffic/applications/"+intString(lanSite)+"?source=internet"); hidden.Blocked != 0 {
		t.Fatalf("internet filter kept LAN rows: %+v", hidden)
	}
	if only := liveDetailReport(t, c, "/api/live-traffic/applications/"+intString(lanSite)+"?source=lan"); only.Blocked != 5 {
		t.Fatalf("LAN filter lost rows: %+v", only)
	}

	moreSite := createStatusSite(t, a, "More Types", true)
	more := make([]accessEvent, 0, 34)
	moreAdd := func(count int, mutate func(*accessEvent)) {
		for range count {
			more = append(more, liveDetailEvent(moreSite, time.Now(), "198.51.100.40", true, mutate))
		}
	}
	moreAdd(10, func(e *accessEvent) { e.managed = managedSignatureResult{Mode: "block", RuleIDs: []int{942100}} })
	moreAdd(9, func(e *accessEvent) { e.managed = managedSignatureResult{Mode: "block", RuleIDs: []int{941100}} })
	moreAdd(8, func(e *accessEvent) { e.status = 429; e.signals = []string{"client_rate"} })
	moreAdd(7, func(e *accessEvent) { e.results = []RuleResult{{RuleID: 9, Action: "block", Result: "matched"}} })
	if e = a.storeAccessBatch(ctx, more); e != nil {
		t.Fatal(e)
	}
	moreDetail := liveDetailReport(t, c, "/api/live-traffic/applications/"+intString(moreSite))
	want := []liveBlockTypeCount{
		{liveBlockTypeSQL, 10}, {liveBlockTypeXSS, 9}, {liveBlockTypeRate, 8}, {liveBlockTypeOther, 7},
	}
	if len(moreDetail.Types) != len(want) {
		t.Fatalf("more-than-three types: %+v", moreDetail.Types)
	}
	for n := range want {
		if moreDetail.Types[n] != want[n] {
			t.Fatalf("type %d = %+v, want %+v", n, moreDetail.Types[n], want[n])
		}
	}
	if sumBlockTypes(moreDetail.Types) != moreDetail.Blocked || moreDetail.Blocked != 34 {
		t.Fatalf("capped type counts must sum to 34: %+v blocked=%d", moreDetail.Types, moreDetail.Blocked)
	}
}

func TestLiveApplicationDetailScopeIntegration(t *testing.T) {
	t.Parallel()
	cfg, _, s := adminFixture(t)
	owner := adminClient(t, s)
	owner.call("POST", "/api/setup", map[string]string{"username": "owner-admin", "password": adminOwnerPW, "secret": cfg.BootstrapSecret}, 201)
	owner.csrf = adminScopeCSRF(t, adminLogin(t, owner, "owner-admin", adminOwnerPW))
	siteA := mustID(t, owner.call("POST", "/api/sites", map[string]any{"name": "Detail scoped", "hostnames": []string{"detail-scoped.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	siteB := mustID(t, owner.call("POST", "/api/sites", map[string]any{"name": "Detail other", "hostnames": []string{"detail-other.test"}, "upstream": "http://127.0.0.1:9", "enabled": true}, 200))
	owner.call("POST", "/api/administrators", map[string]any{"username": "detail-scoped", "password": adminOperatorPW, "role": "operator", "application_scope": []int64{siteA}}, 201)
	scoped := adminClient(t, s)
	scoped.csrf = adminScopeCSRF(t, adminLogin(t, scoped, "detail-scoped", adminOperatorPW))
	scoped.call("GET", "/api/live-traffic/applications/"+intString(siteA), nil, 200)
	scoped.call("GET", "/api/live-traffic/applications/"+intString(siteB), nil, 403)
}

func sumBlockTypes(types []liveBlockTypeCount) int64 {
	var total int64
	for _, entry := range types {
		total += entry.Count
	}
	return total
}

func sumBlockSources(sources []liveBlockSourceCount) int64 {
	var total int64
	for _, entry := range sources {
		total += entry.Count
	}
	return total
}

func intString(value int64) string {
	return strconv.FormatInt(value, 10)
}
