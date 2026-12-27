package app

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestTrafficStatusLimits(t *testing.T) {
	if underAttackMin != 20 || underAttackMultiple != 6 || aboveUsualMin != 10 || aboveUsualMultiple != 2 {
		t.Fatal("status limits changed; update the issue's status table and docs")
	}
	if trendMinutes != 30 || usualKnownMinutes != 60 || usualWindowMinutes != 24*60-30 {
		t.Fatal("status windows changed; update the issue's status table and docs")
	}
	cases := []struct {
		name string
		in   statusInput
		want string
	}{
		{"under attack at 20 with usual 3", statusInput{blockedInternet: 20, usual: 3, lanFlagged: true}, statusUnderAttack},
		{"19 blocked is above usual, not under attack", statusInput{blockedInternet: 19, usual: 3, lanFlagged: true}, statusAboveUsual},
		{"under attack needs more than 6 times usual", statusInput{blockedInternet: 24, usual: 4, lanFlagged: true}, statusAboveUsual},
		{"above usual at 10 with no history", statusInput{blockedInternet: 10, usual: 0, lanFlagged: true}, statusAboveUsual},
		{"9 blocked is normal", statusInput{blockedInternet: 9, usual: 0, lanFlagged: true}, statusNormal},
		{"above usual needs more than 2 times usual", statusInput{blockedInternet: 11, usual: 5, lanFlagged: true}, statusAboveUsual},
		{"exactly 2 times usual is normal", statusInput{blockedInternet: 10, usual: 5, lanFlagged: true}, statusNormal},
		{"one LAN block flags", statusInput{blockedLAN: 1, lanFlagged: true}, statusBlockedLAN},
		{"LAN blocks do not count as internet blocks", statusInput{blockedInternet: 3, blockedLAN: 4, usual: 0, lanFlagged: true}, statusBlockedLAN},
		{"a shared private address does not flag LAN", statusInput{blockedLAN: 9, lanFlagged: false}, statusNormal},
		{"internet blocks outrank LAN blocks", statusInput{blockedInternet: 20, blockedLAN: 3, lanFlagged: true}, statusUnderAttack},
		{"disabled wins", statusInput{blockedInternet: 100, usual: 0, disabled: true, lanFlagged: true}, statusDisabled},
	}
	for _, test := range cases {
		if got := trafficStatusFor(test.in); got != test.want {
			t.Errorf("%s: status = %q, want %q", test.name, got, test.want)
		}
	}
}

func TestUsualMedian(t *testing.T) {
	if got := usualMedian(nil); got != 0 {
		t.Errorf("no history median = %v, want 0", got)
	}
	if got := usualMedian([]usualBucket{{blocked: 50, minutes: 1}}); got != 0 {
		t.Errorf("one busy minute among zeros = %v, want 0", got)
	}
	// 705 zeros, 705 minutes at 10: positions 705 and 706 are 0 and 10.
	if got := usualMedian([]usualBucket{{blocked: 10, minutes: 705}}); got != 5 {
		t.Errorf("half busy median = %v, want 5", got)
	}
	// 705 minutes at 2 and 705 at 5: the middle two differ.
	if got := usualMedian([]usualBucket{{blocked: 2, minutes: 705}, {blocked: 5, minutes: 705}}); got != 3.5 {
		t.Errorf("split median = %v, want 3.5", got)
	}
	// 10 zeros, 700 minutes at 3, 700 at 7: the middle two are 3.
	if got := usualMedian([]usualBucket{{blocked: 3, minutes: 700}, {blocked: 7, minutes: 700}}); got != 3 {
		t.Errorf("mostly busy median = %v, want 3", got)
	}
	// 800 of 1410 minutes at 30 makes 30 the usual value.
	if got := usualMedian([]usualBucket{{blocked: 30, minutes: 800}}); got != 30 {
		t.Errorf("long attack median = %v, want 30", got)
	}
}

type minuteSpan struct {
	site, from, to, blocked int64
}

func insertMinuteRows(t *testing.T, a *App, span minuteSpan) {
	t.Helper()
	_, e := a.db.Exec(context.Background(), `INSERT INTO access_minute_totals (minute, site_id, internet_blocked)
		SELECT date_trunc('minute', now()) - g * interval '1 minute', $1, $2
		FROM generate_series($3::int, $4::int) g`, span.site, span.blocked, span.from, span.to)
	if e != nil {
		t.Fatal(e)
	}
}

func liveStatusReport(t *testing.T, c testAPI) map[int64]trafficStatus {
	t.Helper()
	var parsed struct {
		Statuses []trafficStatus `json:"application_status"`
	}
	if e := json.Unmarshal(c.call("GET", "/api/live-traffic", nil, 200), &parsed); e != nil {
		t.Fatal(e)
	}
	statuses := map[int64]trafficStatus{}
	for _, status := range parsed.Statuses {
		statuses[status.SiteID] = status
	}
	return statuses
}

func createStatusSite(t *testing.T, a *App, name string, enabled bool) int64 {
	t.Helper()
	var id int64
	if e := a.db.QueryRow(context.Background(), `INSERT INTO sites(id,name,hostnames,upstream,enabled) VALUES(
		(SELECT coalesce(max(id),0)+1 FROM sites),$1,ARRAY[$2],'http://127.0.0.1:9',$3) RETURNING id`,
		name, "status-"+name+".example.test", enabled).Scan(&id); e != nil {
		t.Fatal(e)
	}
	return id
}

func blockedEvents(site int64, count int, peer string) []accessEvent {
	now := time.Now()
	batch := make([]accessEvent, 0, count)
	for range count {
		batch = append(batch, accessEvent{site: site, method: "GET", status: 403, at: now, peer: peer, blocked: true})
	}
	return batch
}

func TestTrafficStatusIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "traffic status integration password")
	recentAttack := createStatusSite(t, a, "RecentAttack", true)
	longAttack := createStatusSite(t, a, "LongAttack", true)
	quiet := createStatusSite(t, a, "Quiet", true)
	disabled := createStatusSite(t, a, "Disabled", false)
	// A: 677 busy minutes older than 30 minutes and 33 busy minutes covering
	// the last 30 plus the current minute and the next three. The status query
	// reads its own minute, so a minute that changes while the test runs would
	// otherwise leave the trend's newest complete slot empty. Without excluding
	// the last 30 minutes the median would already be 100.
	insertMinuteRows(t, a, minuteSpan{recentAttack, 30, 706, 100})
	insertMinuteRows(t, a, minuteSpan{recentAttack, -3, 29, 100})
	// B: 800 minutes at 30 blocked, more than half the usual window.
	insertMinuteRows(t, a, minuteSpan{longAttack, 30, 829, 30})
	batch := blockedEvents(recentAttack, 100, "198.51.100.20")
	batch = append(batch, blockedEvents(longAttack, 30, "198.51.100.21")...)
	batch = append(batch, blockedEvents(disabled, 60, "198.51.100.22")...)
	if e := a.storeAccessBatch(ctx, batch); e != nil {
		t.Fatal(e)
	}
	statuses := liveStatusReport(t, c)
	if len(statuses) != 4 {
		t.Fatalf("statuses cover every application: %+v", statuses)
	}
	recent := statuses[recentAttack]
	if recent.Status != statusUnderAttack || recent.Usual == nil || *recent.Usual != 0 {
		t.Fatalf("recent attack should stay under attack with usual 0: %+v", recent)
	}
	if len(recent.TrendBlocked) != trendMinutes || recent.TrendBlocked[trendMinutes-1] != 100 || recent.TrendBlocked[trendMinutes-2] != 100 || recent.TrendBlocked[0] != 100 {
		t.Fatalf("trend should end with the attack: %+v", recent.TrendBlocked)
	}
	long := statuses[longAttack]
	if long.Status != statusNormal || long.Usual == nil || *long.Usual != 30 {
		t.Fatalf("an attack longer than the excluded window becomes usual: %+v", long)
	}
	quietStatus := statuses[quiet]
	if quietStatus.Status != statusNormal || quietStatus.Usual != nil {
		t.Fatalf("a new application reports no usual value while others have hours of history: %+v", quietStatus)
	}
	if statuses[disabled].Status != statusDisabled {
		t.Fatalf("disabled application: %+v", statuses[disabled])
	}
}

func TestTrafficStatusHistoryNotKnownIntegration(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	c := liveTrafficAPI(t, a, cfg, "traffic status history password")
	site := createStatusSite(t, a, "Fresh", true)
	insertMinuteRows(t, a, minuteSpan{site, 10, 10, 5})
	if e := a.storeAccessBatch(ctx, blockedEvents(site, 25, "198.51.100.30")); e != nil {
		t.Fatal(e)
	}
	status := liveStatusReport(t, c)[site]
	if status.Usual != nil {
		t.Fatalf("less than an hour of history must not report a usual value: %+v", status)
	}
	if status.Status != statusUnderAttack {
		t.Fatalf("with usual 0 a 25-block minute is under attack: %+v", status)
	}
}
