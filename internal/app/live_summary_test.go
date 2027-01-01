package app

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestLiveSummaryQueryParsing(t *testing.T) {
	tests := []struct {
		query string
		ok    bool
		check func(*testing.T, liveSummaryQuery)
	}{
		{"", true, func(t *testing.T, q liveSummaryQuery) {
			if q.minutes != liveSummaryMinutesDefault || q.filter.source != "" || len(q.parts) != 0 {
				t.Fatalf("default query = %+v", q)
			}
		}},
		{"?minutes=1&site_id=3&country=nl&source=lan&client_ip=203.0.113.0%2F24&kind=sql_injection&rule_id=942100&result=observed&q=Cloud", true,
			func(t *testing.T, q liveSummaryQuery) {
				f := q.filter
				if q.minutes != 1 || f.site != 3 || f.country != "NL" || f.source != liveSourceLAN || f.kind != "sql_injection" || f.ruleID != 942100 || f.result != "observed" || f.q != "Cloud" || !f.client.IsValid() {
					t.Fatalf("parsed query = %+v", q)
				}
			}},
		{"?exclude_local=true", true, func(t *testing.T, q liveSummaryQuery) {
			if q.filter.source != liveSourceInternet || !q.filter.excludeLo {
				t.Fatalf("exclude_local did not map to the internet source: %+v", q.filter)
			}
		}},
		{"?parts=incidents,groups", true, func(t *testing.T, q liveSummaryQuery) {
			if !q.parts["incidents"] || !q.parts["groups"] || q.parts["top"] {
				t.Fatalf("parts = %+v", q.parts)
			}
		}},
		{"?minutes=2", false, nil},
		{"?minutes=60", true, func(t *testing.T, q liveSummaryQuery) {
			if q.minutes != 60 {
				t.Fatal(q.minutes)
			}
		}},
		{"?minutes=abc", false, nil},
		{"?country=NLD", false, nil},
		{"?country=1A", false, nil},
		{"?source=local", false, nil},
		{"?result=watched", false, nil},
		{"?kind=not_a_kind", false, nil},
		{"?rule_id=0", false, nil},
		{"?site_id=-1", false, nil},
		{"?client_ip=not-an-ip", false, nil},
		{"?parts=everything", false, nil},
		{"?unknown=1", false, nil},
		{"?exclude_local=maybe", false, nil},
		{"?exclude_local=true&source=lan", false, nil},
		{"?q=" + strings.Repeat("x", 129), false, nil},
	}
	for _, test := range tests {
		request := httptest.NewRequestWithContext(context.Background(), "GET", "/api/live-traffic/summary"+test.query, nil)
		query, e := parseLiveSummaryQuery(request)
		if test.ok && e != nil {
			t.Errorf("%q: unexpected error %v", test.query, e)
			continue
		}
		if !test.ok {
			if e == nil {
				t.Errorf("%q: expected a validation error", test.query)
			}
			continue
		}
		if test.check != nil {
			test.check(t, query)
		}
	}
}

func TestLiveBlockKindsAreCompleteAndUnique(t *testing.T) {
	codes := map[string]bool{}
	for _, entry := range liveBlockReasonTypeList() {
		if entry.Code == "" {
			t.Errorf("reason %q has no kind code", entry.Key)
		}
		if entry.Type == "" {
			t.Errorf("reason %q has no kind name", entry.Key)
		}
		codes[entry.Code] = true
		if got := liveBlockKindForReason(entry.Key); got != entry.Code {
			t.Errorf("kind of %q = %q, want %q", entry.Key, got, entry.Code)
		}
		if got := liveBlockKindName(entry.Code); got != entry.Type {
			t.Errorf("name of %q = %q, want %q", entry.Code, got, entry.Type)
		}
		if reasons := liveBlockKindReasons(entry.Code); len(reasons) == 0 {
			t.Errorf("kind %q lists no reasons", entry.Code)
		}
	}
	if liveBlockKindForReason("unknown:key") != "other" || liveBlockKindName("other") != liveBlockTypeOther {
		t.Fatal("an unknown reason must fall back to the other kind")
	}
	search, args := liveTrafficFilter{q: "SQL injection"}.searchSQL("l", []any{})
	if len(args) != 2 {
		t.Fatalf("name search args = %v", args)
	}
	if reasons, ok := args[1].([]string); !ok || len(reasons) == 0 || !slices.Equal(reasons, liveBlockKindReasons("sql_injection")) {
		t.Fatalf("kind name search selects reasons %v", args[1])
	}
	if !strings.Contains(search, liveKindReasonSQL("l")) {
		t.Fatalf("kind name search has no kind condition: %s", search)
	}
}

func TestLiveCountryNames(t *testing.T) {
	if len(liveCountryNames) < 240 {
		t.Fatalf("country name table has %d entries", len(liveCountryNames))
	}
	for code, name := range liveCountryNames {
		if len(code) != 2 || strings.ToUpper(code) != code || name == "" {
			t.Fatalf("bad country entry %q=%q", code, name)
		}
	}
	if liveCountryName("nl") != "Netherlands" || liveCountryName("XX") != "XX" {
		t.Fatal("country name lookup")
	}
	// A country name search matches every name that contains the text, so
	// "Netherlands" also names the Caribbean Netherlands.
	codes := liveCountryCodesNamed("Netherlands")
	if !slices.Contains(codes, "NL") || slices.Contains(codes, "DE") {
		t.Fatalf("country codes named Netherlands = %v", codes)
	}
}

func TestLiveIncidentLevelsFollowTrafficStatusLimits(t *testing.T) {
	tests := []struct {
		count      int64
		usual      float64
		lan        bool
		lanFlagged bool
		want       string
	}{
		{underAttackMin - 1, 0, false, true, liveIncidentLevelRaised},
		{underAttackMin, 0, false, true, liveIncidentLevelAttack},
		{underAttackMin, 3.5, false, true, liveIncidentLevelRaised},
		{aboveUsualMin, 0, false, true, liveIncidentLevelRaised},
		{aboveUsualMin - 1, 0, false, true, ""},
		{aboveUsualMin, 5, false, true, ""},
		{1, 0, true, true, liveIncidentLevelRaised},
		{1, 0, true, false, ""},
		{0, 0, true, true, ""},
	}
	for _, test := range tests {
		if got := liveIncidentLevel(liveIncidentLevelInput{count: test.count, usual: test.usual, lan: test.lan, lanFlagged: test.lanFlagged}); got != test.want {
			t.Errorf("liveIncidentLevel(%d, %v, %v, %v) = %q, want %q", test.count, test.usual, test.lan, test.lanFlagged, got, test.want)
		}
	}
}

func TestLiveStatusForCombinesIncidents(t *testing.T) {
	state, code := liveStatusFor(nil)
	if state != liveStatusStateQuiet || code != liveStatusQuiet {
		t.Fatalf("no incidents = %q/%q", state, code)
	}
	lan := []liveSummaryIncident{{LAN: true, Level: liveIncidentLevelRaised}}
	if state, code := liveStatusFor(lan); state != liveStatusStateRaised || code != liveStatusBlockedLAN {
		t.Fatalf("LAN incident = %q/%q", state, code)
	}
	mixed := []liveSummaryIncident{{Level: liveIncidentLevelRaised, Kind: "sql_injection"}, {Level: liveIncidentLevelAttack, Kind: "login_guessing"}}
	if state, code := liveStatusFor(mixed); state != liveStatusStateAttack || code != liveStatusUnderAttack {
		t.Fatalf("attack incident = %q/%q", state, code)
	}
	if state, code := liveStatusFor([]liveSummaryIncident{{Level: liveIncidentLevelRaised, Kind: "sql_injection"}}); state != liveStatusStateRaised || code != liveStatusAboveUsual {
		t.Fatalf("raised incident = %q/%q", state, code)
	}
}

func TestLiveSummaryShape(t *testing.T) {
	top := []liveSummaryAddressCount{{Address: "198.51.100.1", Blocked: 3}}
	shape, fp := liveSummaryShape(2, 6, top)
	if shape != "many_clients" || !fp {
		t.Fatalf("two peers, three blocks each = %q %v", shape, fp)
	}
	if shape, fp := liveSummaryShape(1, 20, []liveSummaryAddressCount{{Address: "198.51.100.1", Blocked: 20}}); shape != "single_client" || fp {
		t.Fatalf("one client = %q %v", shape, fp)
	}
	if shape, fp := liveSummaryShape(2, 10, []liveSummaryAddressCount{{Address: "198.51.100.1", Blocked: 6}}); shape != "multiple_clients" || fp {
		t.Fatalf("concentrated blocks = %q %v", shape, fp)
	}
	if shape, fp := liveSummaryShape(2, 3, top); shape != "many_clients" && shape != "multiple_clients" || fp {
		t.Fatalf("small group must not be a false-positive indicator: %q %v", shape, fp)
	}
}

func TestLiveAdviceNamesAnOperationAndNoRequestText(t *testing.T) {
	for _, entry := range liveBlockReasonTypeList() {
		advice := liveAdviceForKind(entry.Code)
		if advice.Code == "" || advice.Text == "" || advice.Operation == "" {
			t.Errorf("kind %q advice incomplete: %+v", entry.Code, advice)
		}
	}
	if lan := liveLANAdvice(); lan.Code != "identify_device" {
		t.Fatalf("LAN advice = %+v", lan)
	}
	if quiet := liveQuietAdvice(); quiet.Code != "none" || quiet.Operation != "" {
		t.Fatalf("quiet advice = %+v", quiet)
	}
}

func TestLiveSummaryMessagesUseCountsAndSafeNames(t *testing.T) {
	top := liveSummaryIncident{Kind: "login_guessing", KindName: "Login guessing", PerMinute: 37, GotThrough: 0,
		Sources: []liveSummarySourceCount{{Country: "NL", Name: "Netherlands", Count: 35}}}
	message := liveIncidentMessage(top, 1)
	if message != "37 attempts in the last minute, mostly from Netherlands. Nothing from those addresses got in. 1 other incident to look at." {
		t.Fatalf("message = %q", message)
	}
	top.GotThrough = 4
	top.GotThroughObserved = 1
	if got := liveIncidentMessage(top, 0); got != "37 attempts in the last minute, mostly from Netherlands. 4 requests from the same addresses got in (1 watched only), so check them." {
		t.Fatalf("got-through message = %q", got)
	}
	lan := liveSummaryIncident{LAN: true, PerMinute: 1}
	if got := liveIncidentMessage(lan, 0); got != "1 request from your network in the last minute. Nothing from those addresses got in." {
		t.Fatalf("LAN message = %q", got)
	}
	if got := liveQuietMessage(liveQuietFacts{totals: liveSummaryTotals{liveSummaryCounts: liveSummaryCounts{Requests: 1}}}, 1); got != "1 request in the last 1 minute: 0 blocked, 0 watched only. Nothing unusual." {
		t.Fatalf("quiet message = %q", got)
	}
	if got := liveQuietMessage(liveQuietFacts{totals: liveSummaryTotals{liveSummaryCounts: liveSummaryCounts{Requests: 1, Blocked: 1}}, blockedAddresses: 1}, 1); got != "1 attack attempt from 1 address was blocked; no other request from the same address was answered." {
		t.Fatalf("one blocked attempt message = %q", got)
	}
	if got := liveQuietMessage(liveQuietFacts{totals: liveSummaryTotals{liveSummaryCounts: liveSummaryCounts{Requests: 11, Blocked: 6}},
		blockedAddresses: 2, answered: 5}, 5); got != "6 attack attempts from 2 addresses were blocked; 5 other requests from them were answered." {
		t.Fatalf("small attack message = %q", got)
	}
	if got := liveQuietMessage(liveQuietFacts{totals: liveSummaryTotals{liveSummaryCounts: liveSummaryCounts{Requests: 13, Blocked: 6}},
		blockedAddresses: 2, answered: 5, watchedOnly: 2}, 5); got != "6 attack attempts from 2 addresses were blocked; 5 other requests from them were answered (2 watched only)." {
		t.Fatalf("watched small attack message = %q", got)
	}
	if got := liveQuietMessage(liveQuietFacts{totals: liveSummaryTotals{liveSummaryCounts: liveSummaryCounts{Requests: 2}}}, 30); got != "2 requests in the last 30 minutes: 0 blocked, 0 watched only. Nothing unusual." {
		t.Fatalf("quiet message with requests = %q", got)
	}
	if got := liveQuietMessage(liveQuietFacts{}, 30); got != "No requests matched in the last 30 minutes." {
		t.Fatalf("empty quiet message = %q", got)
	}
}

func TestLiveSummaryQuietStatusNamesSmallAttack(t *testing.T) {
	summary := &liveSummary{
		Totals: liveSummaryTotals{liveSummaryCounts: liveSummaryCounts{Requests: 15, Blocked: 6, Allowed: 9}},
		Top: liveSummaryTop{StoppedAddresses: []liveSummaryAddressCount{
			{Address: "198.51.100.1", Blocked: 4}, {Address: "198.51.100.2", Blocked: 2}}},
		Groups:             liveSummaryGroups{AllowedFromBlockedPeers: 5},
		blockedPeerThrough: liveSummaryBlockedPeerThrough{ruleFree: 5, allowed: 5},
	}
	status := liveSummaryStatusPart(summary, 5)
	if status.State != liveStatusStateQuiet || status.Code != liveStatusQuiet || status.Headline != "All quiet" {
		t.Fatalf("small attack must stay quiet: %+v", status)
	}
	if status.Message != "6 attack attempts from 2 addresses were blocked; 5 other requests from them were answered." {
		t.Fatalf("small attack message = %q", status.Message)
	}
	if strings.Contains(status.Message, "Nothing unusual") {
		t.Fatalf("blocked attempts must not read as nothing unusual: %q", status.Message)
	}
}

// bigLiveSummary builds an answer far over the agent byte budget to exercise
// the default trimming path.
func bigLiveSummary() *liveSummary {
	summary := &liveSummary{Minutes: 30}
	for n := range 40 {
		summary.Incidents.Items = append(summary.Incidents.Items, liveSummaryIncident{Kind: "sql_injection", KindName: "SQL injection", Level: "attack", PerMinute: int64(50 - n),
			Applications: []liveSummaryNameID{{SiteID: int64(n), Name: "Application number one"}},
			Advice:       liveSummaryAdvice{Code: "review_request", Text: "Open one blocked request to see the rule that matched before changing protection.", Operation: "get_request_details"}})
	}
	summary.incidentTotal = len(summary.Incidents.Items)
	for n := range 60 {
		summary.Applications.Items = append(summary.Applications.Items, liveSummaryApplication{SiteID: int64(n), Name: "Application number one", Status: statusUnderAttack,
			TrendBlocked: make([]int64, liveSummaryTrendMinutes), TrendLAN: make([]int64, liveSummaryTrendMinutes), TrendRequests: make([]int64, liveSummaryTrendMinutes)})
	}
	summary.appTotal = len(summary.Applications.Items)
	for n := range 30 {
		summary.Applications.Idle = append(summary.Applications.Idle, liveSummaryNameID{SiteID: int64(n), Name: "Idle application number one"})
	}
	summary.idleTotal = len(summary.Applications.Idle)
	for n := range 60 {
		code := string(rune('A' + n%26))
		summary.Sources.Countries = append(summary.Sources.Countries, liveSummaryCountry{Country: code + code, Name: "Some country name", Allowed: 5, Blocked: 3, Observed: 1})
	}
	summary.countryTotal = len(summary.Sources.Countries)
	for n := range 20 {
		summary.Top.Kinds = append(summary.Top.Kinds, liveSummaryKindCount{Kind: "sql_injection", Name: "SQL injection", Blocked: int64(n + 1)})
		summary.Top.StoppedAddresses = append(summary.Top.StoppedAddresses, liveSummaryAddressCount{Address: "203.0.113.42", Blocked: int64(n + 1)})
		summary.Top.Rules = append(summary.Top.Rules, liveSummaryRuleCount{RuleID: int64(942100 + n), Blocked: int64(n + 1)})
		summary.Groups.Items = append(summary.Groups.Items, liveSummaryGroup{RuleSet: "942100,949110", RuleIDs: []string{"942100", "949110"}, Kind: "sql_injection", KindName: "SQL injection",
			Blocked: 12, Clients: 2, TopClients: []liveSummaryAddressCount{{Address: "203.0.113.42", Blocked: 6}}, TopPaths: []liveSummaryGroupPath{{PathClass: "/search", Blocked: 12}},
			Applications: []liveSummaryGroupApp{{SiteID: 1, Name: "Application number one", Blocked: 12}}, Shape: "many_clients", FalsePositive: true})
	}
	summary.topKindTotal, summary.topStoppedTotal, summary.topRuleTotal = len(summary.Top.Kinds), len(summary.Top.StoppedAddresses), len(summary.Top.Rules)
	summary.groupTotal = len(summary.Groups.Items)
	summary.Top.Countries = append(summary.Top.Countries, summary.Sources.Countries...)
	return summary
}

func TestLiveSummaryDefaultAnswerFitsTheAgentBudget(t *testing.T) {
	summary := bigLiveSummary()
	caps := liveSummaryCapsFor(map[string]bool{})
	body, e := liveSummaryFitBudget(summary, caps)
	if e != nil {
		t.Fatal(e)
	}
	if len(body) > liveSummaryByteBudget {
		t.Fatalf("default answer is %d bytes, want at most %d", len(body), liveSummaryByteBudget)
	}
	if !summary.Coverage.Truncated {
		t.Fatal("a trimmed answer must say it left entries out")
	}
	total := summary.Incidents.Omitted + summary.Applications.Omitted + summary.Applications.IdleOmitted + summary.Sources.Omitted +
		summary.Top.KindsOmitted + summary.Top.StoppedOmitted + summary.Top.RulesOmitted + summary.Top.CountriesOmitted + summary.Groups.Omitted
	if total == 0 {
		t.Fatal("a trimmed answer must count what it left out")
	}
	var parsed liveSummary
	if e := json.Unmarshal(body, &parsed); e != nil {
		t.Fatal(e)
	}
	// Asking for a part by name expands that part and does not apply the
	// agent budget.
	expanded := bigLiveSummary()
	expandedCaps := liveSummaryCapsFor(map[string]bool{"applications": true, "groups": true})
	wideBody, e := liveSummaryFitBudget(expanded, expandedCaps)
	if e != nil {
		t.Fatal(e)
	}
	if len(wideBody) <= len(body) {
		t.Fatalf("expanded part (%d bytes) is not larger than the default (%d bytes)", len(wideBody), len(body))
	}
	if len(expanded.Applications.Items) != 60 || len(expanded.Groups.Items) != 20 {
		t.Fatalf("expanded parts = %d applications, %d groups", len(expanded.Applications.Items), len(expanded.Groups.Items))
	}
}
