package app

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	liveDetailWindowSeconds = 60
	liveDetailMethodLimit   = 24
	liveDetailPathLimit     = 120
	liveDetailAddressLimit  = 64
	liveDetailNameLimit     = 64
	liveDetailNameCount     = 2
	liveDetailRecentLimit   = 5
	liveDetailTypeLimit     = 3
	liveDetailSourceLimit   = 2
)

// liveBlockTypeCount is one bar in the open row's "What was tried" breakdown.
type liveBlockTypeCount struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// liveBlockSourceCount is one bar in the open row's "Where it came from"
// breakdown. Other marks the combined remaining addresses.
type liveBlockSourceCount struct {
	Address string   `json:"address,omitempty"`
	Names   []string `json:"names,omitempty"`
	LAN     bool     `json:"lan,omitempty"`
	Count   int64    `json:"count"`
	Other   bool     `json:"other,omitempty"`
}

// liveBlockedRequest is one of the newest blocked requests in the open row.
// It carries only the recorded method and bounded path class, never a query,
// body or cookie.
type liveBlockedRequest struct {
	At        time.Time `json:"at"`
	Address   string    `json:"address"`
	Names     []string  `json:"names,omitempty"`
	LAN       bool      `json:"lan,omitempty"`
	Method    string    `json:"method"`
	PathClass string    `json:"path_class"`
	Type      string    `json:"type"`
}

// liveApplicationDetail is the last-minute blocked breakdown for one
// application, used only while its Live traffic flow row is open.
type liveApplicationDetail struct {
	SiteID          int64                  `json:"site_id"`
	At              time.Time              `json:"at"`
	WindowSeconds   int                    `json:"window_seconds"`
	Source          string                 `json:"source,omitempty"`
	Blocked         int64                  `json:"blocked"`
	Stopped         int64                  `json:"stopped"`
	LANBlocked      int64                  `json:"lan_blocked"`
	InternetBlocked int64                  `json:"internet_blocked"`
	Types           []liveBlockTypeCount   `json:"types"`
	Sources         []liveBlockSourceCount `json:"sources"`
	Recent          []liveBlockedRequest   `json:"recent"`
}

type liveDetailQueryResult struct {
	at                            time.Time
	total, stopped, lan, internet int64
}
type liveReasonCount struct {
	Reason string `json:"reason"`
	Count  int64  `json:"count"`
}
type livePeerCount struct {
	Peer  string `json:"peer"`
	LAN   bool   `json:"lan"`
	Count int64  `json:"count"`
}
type liveRecentRow struct {
	At        time.Time `json:"at"`
	Peer      string    `json:"peer"`
	LAN       bool      `json:"lan"`
	Method    string    `json:"method"`
	PathClass string    `json:"path_class"`
	Reason    string    `json:"reason"`
}

// liveApplicationDetailQuery aggregates the last minute of blocked rows for
// one application in one pass: reason totals, the two busiest peers and the
// newest five rows. The reason and LAN classifiers read stored metadata only.
func liveApplicationDetailQuery() string {
	lan := liveLANRowSQL("l.peer", "l.location_source", "l.source_network")
	return `WITH recent AS MATERIALIZED (
	SELECT r.id, r.at, r.peer, r.lan, r.method, r.path_class, r.status, r.reason
	FROM (
		SELECT l.id, l.at, l.peer, l.method, l.path_class, l.status,
			(` + lan + `) AS lan,
			(` + liveBlockReasonSQL("l") + `) AS reason
		FROM access_logs l
		WHERE l.at >= now() - interval '1 minute'
			AND l.site_id = $1
			AND l.blocked
	) r
	WHERE $2 = '' OR ($2 = 'lan' AND r.lan) OR ($2 = 'internet' AND NOT r.lan)
)
SELECT now(),
	(SELECT count(*) FROM recent),
	(SELECT count(*) FROM recent WHERE status >= 400),
	(SELECT count(*) FROM recent WHERE lan),
	(SELECT count(*) FROM recent WHERE NOT lan),
	coalesce((SELECT jsonb_agg(jsonb_build_object('reason', reason, 'count', n) ORDER BY n DESC, reason)
		FROM (SELECT reason, count(*) AS n FROM recent GROUP BY reason) x), '[]'::jsonb),
	coalesce((SELECT jsonb_agg(jsonb_build_object('peer', peer, 'lan', lan, 'count', n) ORDER BY n DESC, peer)
		FROM (SELECT peer, bool_or(lan) AS lan, count(*) AS n FROM recent GROUP BY peer ORDER BY n DESC, peer LIMIT 2) y), '[]'::jsonb),
	coalesce((SELECT jsonb_agg(jsonb_build_object('at', at, 'peer', peer, 'lan', lan, 'method', method, 'path_class', path_class, 'reason', reason) ORDER BY at DESC, id DESC)
		FROM (SELECT id, at, peer, lan, method, path_class, reason FROM recent ORDER BY at DESC, id DESC LIMIT 5) z), '[]'::jsonb)`
}

// parseLiveTrafficDetailQuery reads the detail route's only switch, the
// source filter, refusing unknown parameters by name so a mistyped filter
// cannot silently widen the breakdown. The query string is read strictly,
// like the access-log listing and the event tail, so a pair the standard
// parser skips is refused instead of escaping the allowlist.
func parseLiveTrafficDetailQuery(r *http.Request) (string, error) {
	values, e := strictQueryValues(r)
	if e != nil {
		return "", e
	}
	for name := range values {
		switch name {
		case "source":
		default:
			return "", invalid("unknown filter " + name)
		}
	}
	source := values.Get("source")
	if source != "" && source != liveSourceLAN && source != liveSourceInternet {
		return "", invalid("source must be lan or internet")
	}
	return source, nil
}

// liveTrafficApplication serves one application's last-minute blocked
// breakdown for its open Live traffic flow row.
func (a *App) liveTrafficApplication(w http.ResponseWriter, r *http.Request, _ identity) error {
	site, e := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if e != nil || site < 1 {
		return invalid("invalid application id")
	}
	source, e := parseLiveTrafficDetailQuery(r)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	detail, e := a.liveApplicationDetail(ctx, site, source)
	if e != nil {
		return e
	}
	respond(w, 200, detail)
	return nil
}

func (a *App) liveApplicationDetail(ctx context.Context, site int64, source string) (liveApplicationDetail, error) {
	var exists bool
	if e := a.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sites WHERE id=$1)`, site).Scan(&exists); e != nil {
		return liveApplicationDetail{}, e
	}
	if !exists {
		return liveApplicationDetail{}, apiError{404, "application not found"}
	}
	var result liveDetailQueryResult
	var typesRaw, sourcesRaw, recentRaw []byte
	e := a.db.QueryRow(ctx, liveApplicationDetailQuery(), site, source).Scan(
		&result.at, &result.total, &result.stopped, &result.lan, &result.internet,
		&typesRaw, &sourcesRaw, &recentRaw)
	if e != nil {
		return liveApplicationDetail{}, e
	}
	reasons, peers, recent, e := decodeLiveDetailJSON(typesRaw, sourcesRaw, recentRaw)
	if e != nil {
		return liveApplicationDetail{}, e
	}
	names, e := loadAddressNames(ctx, a.db)
	if e != nil {
		return liveApplicationDetail{}, e
	}
	return liveApplicationDetail{
		SiteID:          site,
		At:              result.at,
		WindowSeconds:   liveDetailWindowSeconds,
		Source:          source,
		Blocked:         result.total,
		Stopped:         result.stopped,
		LANBlocked:      result.lan,
		InternetBlocked: result.internet,
		Types:           liveTopBlockTypes(reasons, result.total),
		Sources:         liveTopBlockSources(peers, result.total, names),
		Recent:          liveDetailRecent(recent, names),
	}, nil
}

func decodeLiveDetailJSON(typesRaw, sourcesRaw, recentRaw []byte) ([]liveReasonCount, []livePeerCount, []liveRecentRow, error) {
	var reasons []liveReasonCount
	if e := json.Unmarshal(typesRaw, &reasons); e != nil {
		return nil, nil, nil, e
	}
	var peers []livePeerCount
	if e := json.Unmarshal(sourcesRaw, &peers); e != nil {
		return nil, nil, nil, e
	}
	var recent []liveRecentRow
	if e := json.Unmarshal(recentRaw, &recent); e != nil {
		return nil, nil, nil, e
	}
	return reasons, peers, recent, nil
}

// liveTopBlockTypes merges recorded reasons into display types, keeps the
// three largest and folds the rest into Other so the bars always sum to the
// row's blocked count.
func liveTopBlockTypes(counts []liveReasonCount, total int64) []liveBlockTypeCount {
	if total <= 0 {
		return []liveBlockTypeCount{}
	}
	entries := liveSortedBlockTypes(counts)
	if len(entries) > liveDetailTypeLimit {
		entries = entries[:liveDetailTypeLimit]
	}
	return liveFoldRemainingTypes(append([]liveBlockTypeCount{}, entries...), total)
}

func liveSortedBlockTypes(counts []liveReasonCount) []liveBlockTypeCount {
	byType := map[string]int64{}
	for _, item := range counts {
		if item.Count > 0 {
			byType[liveBlockTypeForReason(item.Reason)] += item.Count
		}
	}
	entries := make([]liveBlockTypeCount, 0, len(byType))
	for name, count := range byType {
		entries = append(entries, liveBlockTypeCount{Name: name, Count: count})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Count != entries[j].Count {
			return entries[i].Count > entries[j].Count
		}
		return entries[i].Name < entries[j].Name
	})
	return entries
}

func liveFoldRemainingTypes(out []liveBlockTypeCount, total int64) []liveBlockTypeCount {
	var shown int64
	for _, entry := range out {
		shown += entry.Count
	}
	rest := total - shown
	if rest <= 0 {
		return out
	}
	for n := range out {
		if out[n].Name == liveBlockTypeOther {
			out[n].Count += rest
			return out
		}
	}
	return append(out, liveBlockTypeCount{Name: liveBlockTypeOther, Count: rest})
}

// liveTopBlockSources keeps the two busiest addresses and adds Other addresses
// for the remainder, annotating names and LAN state.
func liveTopBlockSources(peers []livePeerCount, total int64, names addressNames) []liveBlockSourceCount {
	out := []liveBlockSourceCount{}
	var shown int64
	for _, peer := range peers {
		if peer.Count <= 0 {
			continue
		}
		if len(out) >= liveDetailSourceLimit {
			break
		}
		out = append(out, liveBlockSourceCount{
			Address: liveClipText(peer.Peer, liveDetailAddressLimit),
			Names:   liveDetailNames(names, peer.Peer),
			LAN:     peer.LAN,
			Count:   peer.Count,
		})
		shown += peer.Count
	}
	if rest := total - shown; rest > 0 {
		out = append(out, liveBlockSourceCount{Other: true, Count: rest})
	}
	return out
}

func liveDetailRecent(rows []liveRecentRow, names addressNames) []liveBlockedRequest {
	out := make([]liveBlockedRequest, 0, len(rows))
	for _, row := range rows {
		out = append(out, liveBlockedRequest{
			At:        row.At,
			Address:   liveClipText(row.Peer, liveDetailAddressLimit),
			Names:     liveDetailNames(names, row.Peer),
			LAN:       row.LAN,
			Method:    liveClipText(row.Method, liveDetailMethodLimit),
			PathClass: liveClipText(row.PathClass, liveDetailPathLimit),
			Type:      liveBlockTypeForReason(row.Reason),
		})
	}
	return out
}

func liveDetailNames(names addressNames, peer string) []string {
	matched := names.match(peer)
	out := make([]string, 0, min(liveDetailNameCount, len(matched)))
	for _, name := range matched {
		if len(out) >= liveDetailNameCount {
			break
		}
		out = append(out, liveClipText(name, liveDetailNameLimit))
	}
	return out
}

// liveClipText makes an externally supplied display value safe to show as
// one bounded line: invalid UTF-8 and control characters are cleaned,
// whitespace collapses, and the result is cut to limit runes.
func liveClipText(raw string, limit int) string {
	clean := strings.ToValidUTF8(raw, "\uFFFD")
	clean = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, clean)
	clean = strings.Join(strings.Fields(clean), " ")
	if utf8.RuneCountInString(clean) <= limit {
		return clean
	}
	runes := []rune(clean)
	if limit <= 1 {
		return "…"
	}
	return string(runes[:limit-1]) + "…"
}
