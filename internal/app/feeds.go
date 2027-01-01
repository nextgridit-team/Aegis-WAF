package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type feedDocument struct {
	SchemaVersion int             `json:"schema_version"`
	Rules         []feedCandidate `json:"rules"`
}
type feedCandidate struct {
	ID   string   `json:"id"`
	Rule RuleSpec `json:"rule"`
}

// Rule feeds are public HTTPS documents. Do not permit credentials, nonstandard
// ports, redirects, private targets or proxy-environment bypasses of these checks.
func feedURL(raw string) (*url.URL, error) {
	if len(raw) > 2048 {
		return nil, refused("feed URL is too long", refusalProblem{Code: codeTooLarge, Field: "url", Received: len(raw), Limit: maxLimit(2048, "bytes"), Hint: "use a feed URL of at most 2048 bytes"})
	}
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || (u.Port() != "" && u.Port() != "443") {
		return nil, refused("provide a public HTTPS URL without credentials, query parameters or a nonstandard port", refusalProblem{Code: codeInvalidValue, Field: "url", Hint: "use an https URL with a public host and no credentials, query string, fragment or nonstandard port"})
	}
	if ip, e := netip.ParseAddr(u.Hostname()); e == nil && !feedPublicIP(ip) {
		return nil, refused("feed URL must use a public address", refusalProblem{Code: codeInvalidValue, Field: "url", Received: u.Hostname(), Hint: "use a feed URL whose host is a public address"})
	}
	return u, nil
}
func feedPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, raw := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2001::/32", "2002::/16", "64:ff9b::/96", "64:ff9b:1::/48", "::/96"} {
		if netip.MustParsePrefix(raw).Contains(ip) {
			return false
		}
	}
	return true
}
func feedTransport() *http.Transport {
	return &http.Transport{TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, e := net.SplitHostPort(address)
		if e != nil {
			return nil, e
		}
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if e != nil || len(ips) == 0 {
			return nil, errors.New("feed host lookup failed")
		}
		for _, ip := range ips {
			if !feedPublicIP(ip) {
				return nil, errors.New("feed host resolves to a non-public address")
			}
		}
		var last error
		dialer := net.Dialer{Timeout: 5 * time.Second}
		for _, ip := range ips {
			var c net.Conn
			c, last = dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if last == nil {
				return c, nil
			}
		}
		return nil, last
	}}
}
func parseFeed(raw []byte, site int64) (feedDocument, error) {
	var doc feedDocument
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(&doc); e != nil {
		return doc, invalid("feed is not a supported JSON rule document")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return doc, invalid("feed must contain one JSON document")
	}
	if doc.SchemaVersion != 1 || doc.Rules == nil || len(doc.Rules) > 100 {
		return doc, invalid("feed schema_version must be 1 and rules must contain at most 100 entries")
	}
	seen := map[string]bool{}
	for n := range doc.Rules {
		item := &doc.Rules[n]
		if len(item.ID) < 1 || len(item.ID) > 64 || !namedKey.MatchString(item.ID) || seen[item.ID] {
			return doc, invalid("feed rule IDs must be unique names of 1–64 letters, numbers, dots, underscores or hyphens")
		}
		seen[item.ID] = true
		item.Rule.Scope.SiteID = site
		item.Rule.Action = "observe"
		item.Rule.EvidenceIDs = nil
		if _, e := compileRule(item.Rule); e != nil {
			return doc, invalid("feed contains an invalid rule: " + e.Error())
		}
	}
	return doc, nil
}
func (a *App) fetchFeed(ctx context.Context, rawURL, etag string, site int64) (feedDocument, string, bool, error) {
	var doc feedDocument
	parsed, e := feedURL(rawURL)
	if e != nil {
		return doc, "", false, e
	}
	req, e := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if e != nil {
		return doc, "", false, invalid("invalid feed URL")
	}
	req.Header.Set("Accept", "application/json")
	if parsed.Hostname() == "api.github.com" && strings.HasPrefix(parsed.Path, "/repos/") && strings.Contains(parsed.Path, "/contents/") {
		req.Header.Set("Accept", "application/vnd.github.raw+json")
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	transport := a.feedHTTP
	if transport == nil {
		transport = feedTransport()
	}
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, e := client.Do(req)
	if e != nil {
		return doc, "", false, apiError{502, "feed download failed; check public DNS, HTTPS reachability and certificate trust"}
	}
	defer response.Body.Close()
	if response.StatusCode == 304 && etag != "" {
		return doc, etag, true, nil
	}
	if response.StatusCode != 200 {
		return doc, "", false, apiError{502, "feed server returned HTTP " + strconv.Itoa(response.StatusCode)}
	}
	raw, e := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if e != nil || len(raw) > 1<<20 {
		return doc, "", false, invalid("feed exceeds 1 MiB or could not be read")
	}
	doc, e = parseFeed(raw, site)
	if e != nil {
		return doc, "", false, e
	}
	nextETag := response.Header.Get("ETag")
	if len(nextETag) > 256 {
		nextETag = ""
	}
	return doc, nextETag, false, nil
}

// feedSyncRequest identifies one feed sync and its audit context. A manual
// sync sets force to skip the schedule check.
type feedSyncRequest struct {
	id    int64
	actor string
	force bool
}

// feedSyncTarget is the feed row a sync operates on.
type feedSyncTarget struct {
	url  string
	etag string
	site int64
	due  bool
}

// syncFeed syncs feed id when its schedule is due. A zero summary means the
// feed was skipped as not due; failures are recorded on the feed row itself.
func (a *App) syncFeed(ctx context.Context, id int64, actor string) (feedSyncSummary, error) {
	return a.syncFeedReq(ctx, feedSyncRequest{id: id, actor: actor})
}

// syncFeedNow syncs feed id immediately, skipping the schedule check.
func (a *App) syncFeedNow(ctx context.Context, id int64, actor string) (feedSyncSummary, error) {
	return a.syncFeedReq(ctx, feedSyncRequest{id: id, actor: actor, force: true})
}

func (a *App) syncFeedReq(ctx context.Context, req feedSyncRequest) (summary feedSyncSummary, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	conn, target, e := a.lockFeedForSync(ctx, req.id)
	if e != nil {
		return summary, e
	}
	// The lock outlives ctx: cleanup runs on its own deadline because the
	// sync's context can already be cancelled when it fires.
	defer func() {
		release, releaseCancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer releaseCancel()
		unlockFeedSync(release, conn, req.id)
	}()
	if !req.force && !target.due {
		return summary, nil
	}
	defer a.recordFeedSyncFailure(ctx, conn, req.id, &resultErr)
	fetched, e := a.fetchFeedUpdate(ctx, target)
	if e != nil {
		if errors.Is(e, errUnsignedBuildRelease) {
			if recordErr := a.recordFeedCalm(ctx, conn, req.id, e.Error()); recordErr != nil {
				return summary, recordErr
			}
			summary.Notice = e.Error()
			return summary, nil
		}
		return summary, e
	}
	tx, e := conn.Begin(ctx)
	if e != nil {
		return summary, e
	}
	defer rollbackFeedSync(ctx, tx, req.id)
	changes, e := a.stageFeedSyncUpdate(ctx, tx, req.id, target, fetched)
	if e != nil {
		return summary, e
	}
	if target.site == 0 {
		if summary, e = a.followCommunityPolicies(ctx, tx, req.id); e != nil {
			return summary, e
		}
	}
	summary.RulesAdded, summary.RulesUpdated = catalogueChangeIDs(changes.Added), catalogueChangeIDs(changes.Updated)
	return summary, commitFeedSync(ctx, tx, req, fetched.nextETag, changes)
}

// lockFeedForSync takes the per-feed advisory lock and loads the feed row.
// The caller must release the lock and the connection via unlockFeedSync.
func (a *App) lockFeedForSync(ctx context.Context, id int64) (*pgxpool.Conn, feedSyncTarget, error) {
	conn, e := a.db.Acquire(ctx)
	if e != nil {
		return nil, feedSyncTarget{}, e
	}
	// The advisory lock key mixes the schema into the feed id: PostgreSQL
	// advisory locks are database-global and ignore search_path, so schemas
	// sharing one database (parallel tests, or deployments that partition a
	// database by schema) must not block each other's syncs of the same feed
	// id. In a single-schema deployment every session resolves the same
	// current_schema(), so XOR-ing its hash is a fixed bijection on feed
	// ids — distinct feeds keep distinct keys, the same feed keeps the same
	// key across sessions, and lock semantics are unchanged.
	var locked bool
	if e = conn.QueryRow(ctx, "SELECT pg_try_advisory_lock(700020,$1::int # hashtext(current_schema()))", id).Scan(&locked); e != nil {
		conn.Release()
		return nil, feedSyncTarget{}, e
	}
	if !locked {
		conn.Release()
		return nil, feedSyncTarget{}, apiError{409, "this feed is already syncing"}
	}
	target, e := loadFeedSyncTarget(ctx, conn, id)
	if e != nil {
		conn.Release()
		return nil, feedSyncTarget{}, e
	}
	return conn, target, nil
}

// unlockFeedSync releases the per-feed advisory lock and returns the
// connection to the pool. A failed unlock closes the connection instead: the
// pool then destroys it, and the server-side lock dies with the session.
func unlockFeedSync(ctx context.Context, conn *pgxpool.Conn, id int64) {
	// The key derivation must mirror lockFeedForSync exactly: the unlock
	// runs on the locked session, which resolves the same current_schema().
	if _, e := conn.Exec(ctx, "SELECT pg_advisory_unlock(700020,$1::int # hashtext(current_schema()))", id); e != nil {
		if closeErr := conn.Conn().Close(ctx); closeErr != nil {
			slog.Error("failed to close the locked feed connection", "feed_id", id, "error", closeErr)
		}
	}
	conn.Release()
}

// rollbackFeedSync aborts an unfinished feed sync transaction. Rolling back
// after a commit fails with ErrTxClosed, which is expected and not logged.
func rollbackFeedSync(ctx context.Context, tx pgx.Tx, id int64) {
	if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
		slog.Error("feed sync rollback failed", "feed_id", id, "error", e)
	}
}

// recordFeedSyncFailure notes a failed sync attempt on the feed row after the
// sync returns. It runs on a context detached from the sync's cancellation:
// the failure being recorded can be the sync context expiring.
func (a *App) recordFeedSyncFailure(ctx context.Context, conn *pgxpool.Conn, id int64, resultErr *error) {
	if *resultErr == nil {
		return
	}
	record, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if _, e := conn.Exec(record, "UPDATE rule_feeds SET last_attempt=now(),next_sync=now()+interval '12 hours',error=$2,notice='' WHERE id=$1", id, (*resultErr).Error()); e != nil {
		slog.Error("failed to record feed sync failure", "feed_id", id, "error", e)
	}
}

// recordFeedCalm notes a sync that found only this build's own unsigned
// release. The calm notice replaces any error, the last completed signed sync
// stays unchanged, and the ETag is kept so a later signed descriptor is
// fetched rather than answered as unchanged.
func (a *App) recordFeedCalm(ctx context.Context, conn *pgxpool.Conn, id int64, notice string) error {
	record, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	_, e := conn.Exec(record, "UPDATE rule_feeds SET last_attempt=now(),next_sync=now()+interval '12 hours',error='',notice=$2 WHERE id=$1", id, notice)
	return e
}

// loadFeedSyncTarget reads the feed row a sync will operate on.
func loadFeedSyncTarget(ctx context.Context, conn *pgxpool.Conn, id int64) (feedSyncTarget, error) {
	var target feedSyncTarget
	e := conn.QueryRow(ctx, "SELECT url,etag,coalesce(site_id,0),next_sync<=now() FROM rule_feeds WHERE id=$1", id).Scan(&target.url, &target.etag, &target.site, &target.due)
	if errors.Is(e, pgx.ErrNoRows) {
		return target, apiError{404, "feed not found"}
	}
	return target, e
}

// feedFetchResult carries everything one fetch of a feed or catalogue yields.
type feedFetchResult struct {
	doc        feedDocument
	manifest   ruleManifest
	candidates []catalogueCandidate
	detections []detectionFile
	nextETag   string
	unchanged  bool
}

// fetchFeedUpdate fetches the catalogue or feed document from target.url.
func (a *App) fetchFeedUpdate(ctx context.Context, target feedSyncTarget) (feedFetchResult, error) {
	var result feedFetchResult
	var e error
	if target.site == 0 {
		result.manifest, result.candidates, result.detections, result.nextETag, result.unchanged, e = a.fetchCatalogue(ctx, target.url, target.etag)
		return result, e
	}
	result.doc, result.nextETag, result.unchanged, e = a.fetchFeed(ctx, target.url, target.etag, target.site)
	return result, e
}

// stageFeedSyncUpdate stages the fetched revision inside tx: catalogue
// changes serialize with policy writes and simulation receipts, the source
// row is locked before candidate mutations, and growth limits apply.
func (a *App) stageFeedSyncUpdate(ctx context.Context, tx pgx.Tx, id int64, target feedSyncTarget, fetched feedFetchResult) (catalogueChanges, error) {
	if target.site == 0 {
		if _, e := tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
			return catalogueChanges{}, e
		}
	}
	// Lock the source before candidate mutations; a removed source cannot reappear.
	var existing int64
	if e := tx.QueryRow(ctx, "SELECT id FROM rule_feeds WHERE id=$1 FOR UPDATE", id).Scan(&existing); e != nil {
		return catalogueChanges{}, e
	}
	if fetched.unchanged {
		return catalogueChanges{}, nil
	}
	if target.site == 0 {
		return commitCatalogue(ctx, tx, catalogueCommit{ID: id, Manifest: fetched.manifest, Items: fetched.candidates, Detections: fetched.detections, Limits: a.growthLimits()})
	}
	return catalogueChanges{}, stageFeedItems(ctx, tx, id, fetched.doc, a.growthLimits())
}

// stageFeedItems replaces a site feed's staged entries with doc's rules.
func stageFeedItems(ctx context.Context, tx pgx.Tx, id int64, doc feedDocument, limits *growthLimits) error {
	var stagedBefore int
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM rule_feed_items WHERE feed_id=$1", id).Scan(&stagedBefore); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, "UPDATE rule_feed_items SET available=false WHERE feed_id=$1", id); e != nil {
		return e
	}
	for _, item := range doc.Rules {
		raw, e := json.Marshal(item.Rule)
		if e != nil {
			return fmt.Errorf("stage rule %s: %w", item.ID, e)
		}
		if _, e := tx.Exec(ctx, "INSERT INTO rule_feed_items(feed_id,entry_id,spec) VALUES($1,$2,$3) ON CONFLICT(feed_id,entry_id) DO UPDATE SET spec=excluded.spec,available=true", id, item.ID, raw); e != nil {
			return e
		}
	}
	return checkSiteFeedGrowth(ctx, tx, id, limits, stagedBefore)
}

// commitFeedSync records the successful sync, names added or revised
// catalogue rules in the audit trail and commits the transaction.
func commitFeedSync(ctx context.Context, tx pgx.Tx, req feedSyncRequest, nextETag string, changes catalogueChanges) error {
	if _, e := tx.Exec(ctx, "UPDATE rule_feeds SET last_attempt=now(),last_success=now(),next_sync=now()+interval '12 hours',error='',notice='',etag=$2 WHERE id=$1", req.id, nextETag); e != nil {
		return e
	}
	if e := audit(ctx, tx, req.actor, "feed.synced", strconv.FormatInt(req.id, 10)); e != nil {
		return e
	}
	if e := auditCatalogueChanges(ctx, tx, req.actor, req.id, changes); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// FeedWorker synchronizes the configured threat feeds until ctx is cancelled.
func (a *App) FeedWorker(ctx context.Context) {
	// Zero keeps the production cadence; tests inject a shorter interval so
	// scheduled-sync enforcement is observed without waiting a full tick.
	interval := a.cfg.FeedInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !a.initialized.Load() {
				continue
			}
			c, cancel := context.WithTimeout(ctx, 3*time.Second)
			rows, e := a.db.Query(c, "SELECT id FROM rule_feeds WHERE next_sync<=now() ORDER BY next_sync LIMIT 20")
			ids := []int64{}
			if e == nil {
				for rows.Next() {
					var id int64
					if rows.Scan(&id) == nil {
						ids = append(ids, id)
					}
				}
				rows.Close()
			}
			cancel()
			for _, id := range ids {
				if ctx.Err() != nil {
					return
				}
				summary, e := a.syncFeed(ctx, id, "scheduler")
				if e != nil {
					slog.Error("scheduled feed sync failed", "feed_id", id, "error", e)
				} else if summary.Notice != "" {
					slog.Info(summary.Notice, "feed_id", id)
				}
			}
		}
	}
}

// feedCreateInput is the request shape of POST /api/rule-feeds. It is a
// named type so the application-scope check decodes exactly the request
// the handler decodes.
type feedCreateInput struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	SiteID int64  `json:"site_id"`
}

func (a *App) createFeed(w http.ResponseWriter, r *http.Request, i identity) error {
	var body feedCreateInput
	if e := decode(w, r, &body); e != nil {
		return e
	}
	body.Name = strings.TrimSpace(body.Name)
	if len(body.Name) < 1 || len(body.Name) > 120 {
		return refused("provide a feed name of 1–120 bytes", refusalProblem{Code: codeInvalidValue, Field: "name", Limit: rangeLimit(1, 120), Hint: "give the feed a name of 1–120 bytes"})
	}
	if _, e := feedURL(body.URL); e != nil {
		return e
	}
	var id int64
	ctx := r.Context()
	e := a.change(ctx, func(tx pgx.Tx) error {
		var total int
		if e := tx.QueryRow(ctx, "SELECT count(*) FROM rule_feeds").Scan(&total); e != nil {
			return e
		}
		if total >= 20 {
			return refusedAt(409, "at most 20 rule feeds are supported", refusalProblem{Code: codeTooMany, Limit: maxLimit(20, "rule feeds"), Hint: "delete a rule feed before adding another"})
		}
		if body.SiteID == 0 {
			var exists bool
			if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM rule_feeds WHERE site_id IS NULL AND url=$1)", body.URL).Scan(&exists); e != nil {
				return e
			}
			if exists {
				return refusedAt(409, "this workspace source is already configured", refusalProblem{Code: codeConflict, Field: "url", Received: body.URL, Hint: "use the existing feed or a different URL"})
			}
		}

		var exists bool
		if body.SiteID < 0 {
			return refused("invalid application scope", refusalProblem{Code: codeInvalidValue, Field: "site_id", Received: body.SiteID, Hint: "use 0 for the workspace or an existing application id"})
		}
		if e := tx.QueryRow(ctx, "SELECT $1::bigint=0 OR EXISTS(SELECT 1 FROM sites WHERE id=$1)", body.SiteID).Scan(&exists); e != nil {
			return e
		}
		if !exists {
			return refused("choose an existing application", refusalProblem{Code: codeNotFound, Field: "site_id", Received: body.SiteID, Hint: "list applications and use an existing site_id"})
		}
		if e := tx.QueryRow(ctx, "INSERT INTO rule_feeds(name,url,site_id) VALUES($1,$2,nullif($3::bigint,0)) RETURNING id", body.Name, body.URL, body.SiteID).Scan(&id); e != nil {
			return e
		}
		if body.SiteID == 0 && body.URL == communityFeedURL {
			// An explicitly restored official source can be followed again. Its
			// previous policies stay pinned until the administrator opts in.
			if _, e := tx.Exec(ctx, "INSERT INTO built_in_rule_feeds(key,feed_id) VALUES('aegis-community',$1) ON CONFLICT(key) DO UPDATE SET feed_id=excluded.feed_id WHERE built_in_rule_feeds.feed_id IS NULL", id); e != nil {
				return e
			}
		}
		return audit(ctx, tx, i.Username, "feed.created", strconv.FormatInt(id, 10))
	})
	if e != nil {
		return e
	}
	respond(w, 201, map[string]int64{"id": id})
	return nil
}
func (a *App) importFeed(w http.ResponseWriter, r *http.Request, i identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	imported := []int64{}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		var site int64
		e := tx.QueryRow(ctx, "SELECT coalesce(site_id,0) FROM rule_feeds WHERE id=$1 FOR UPDATE", id).Scan(&site)
		if errors.Is(e, pgx.ErrNoRows) {
			return refusedAt(404, "feed not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list rule feeds and use a current feed id"})
		}
		if e != nil {
			return e
		}
		if site == 0 {
			return refused("workspace catalogue rules are selected directly in policy groups", refusalProblem{Code: codeInvalidValue, Field: "id", Received: id, Hint: "select workspace catalogue rules in policy groups instead of importing them as drafts"})
		}
		rows, e := tx.Query(ctx, "SELECT entry_id,spec FROM rule_feed_items WHERE feed_id=$1 AND available AND spec IS DISTINCT FROM imported_spec ORDER BY entry_id", id)
		if e != nil {
			return e
		}
		items := []feedCandidate{}
		for rows.Next() {
			var entry string
			var raw []byte
			if e = rows.Scan(&entry, &raw); e != nil {
				rows.Close()
				return e
			}
			var spec RuleSpec
			if e = json.Unmarshal(raw, &spec); e != nil {
				rows.Close()
				return e
			}
			items = append(items, feedCandidate{entry, spec})
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return e
		}
		for _, item := range items {
			item.Rule.Scope.SiteID = site
			item.Rule.Action = "observe"
			if _, e = compileRule(item.Rule); e != nil {
				return e
			}
			if e = checkRuleSite(ctx, tx, site, 0); e != nil {
				return e
			}
			raw, marshalErr := json.Marshal(item.Rule)
			if marshalErr != nil {
				return marshalErr
			}
			var rule int64
			if e = tx.QueryRow(ctx, "INSERT INTO rules(site_id,spec,created_by,updated_by) VALUES($1,$2,$3,$3) RETURNING id", site, raw, i.Username).Scan(&rule); e != nil {
				return e
			}
			if _, e = tx.Exec(ctx, "UPDATE rule_feed_items SET imported_spec=spec,rule_id=$3 WHERE feed_id=$1 AND entry_id=$2", id, item.ID, rule); e != nil {
				return e
			}
			if e = ruleHistory(ctx, tx, rule, i.Username); e != nil {
				return e
			}
			imported = append(imported, rule)
		}
		return audit(ctx, tx, i.Username, "feed.imported_drafts", strconv.FormatInt(id, 10))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"rule_ids": imported, "enabled": false})
	return nil
}
func feedAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/rule-feeds", a.wrap(true, func(w http.ResponseWriter, r *http.Request, _ identity) error {
		return a.list(w, r, `SELECT f.id,f.name,f.url,f.site_id,f.last_attempt,f.last_success,f.next_sync,f.error,f.notice,(SELECT max(c.updated_at) FROM rule_catalog c WHERE c.feed_id=f.id) AS catalogue_published_at,f.manifest_revision AS catalogue_revision,CASE WHEN f.site_id IS NULL THEN (SELECT count(*) FROM rule_catalog c WHERE c.feed_id=f.id AND c.available) ELSE (SELECT count(*) FROM rule_feed_items i WHERE i.feed_id=f.id AND i.available) END AS candidates,(SELECT count(*) FROM rule_feed_items i WHERE i.feed_id=f.id AND i.available AND i.spec IS DISTINCT FROM i.imported_spec) AS pending,CASE WHEN f.site_id IS NULL THEN (SELECT count(*) FROM rule_catalog c WHERE c.feed_id=f.id) ELSE (SELECT count(*) FROM rule_feed_items i WHERE i.feed_id=f.id) END AS rule_count,`+strconv.Itoa(a.feedSourceRuleLimit())+` AS rule_limit FROM rule_feeds f ORDER BY f.id`)
	}))
	m.HandleFunc("POST /api/rule-feeds", a.wrap(true, a.createFeed))
	m.HandleFunc("GET /api/rule-feeds/{id}/items", a.wrap(true, func(w http.ResponseWriter, r *http.Request, _ identity) error {
		id, e := resourceID(r)
		if e != nil {
			return e
		}
		var workspace bool
		if e = a.db.QueryRow(r.Context(), "SELECT site_id IS NULL FROM rule_feeds WHERE id=$1", id).Scan(&workspace); e != nil {
			return e
		}
		if workspace {
			return a.listCatalogueItems(w, r, id)
		}
		return a.list(w, r, "SELECT entry_id,spec,available,rule_id,spec IS DISTINCT FROM imported_spec AS pending FROM rule_feed_items WHERE feed_id="+strconv.FormatInt(id, 10)+" ORDER BY entry_id")
	}))
	m.HandleFunc("POST /api/rule-feeds/{id}/sync", a.wrap(true, func(w http.ResponseWriter, r *http.Request, i identity) error {
		id, e := resourceID(r)
		if e != nil {
			return e
		}
		summary, e := a.syncFeedNow(r.Context(), id, i.Username)
		if e != nil {
			return e
		}
		body := map[string]any{"synced": true, "policies_updated": summary.PoliciesUpdated, "rules_deselected": summary.RulesDeselected, "rules_added": summary.RulesAdded, "rules_updated": summary.RulesUpdated}
		if summary.Notice != "" {
			body["notice"] = summary.Notice
		}
		respond(w, 200, body)
		return nil
	}))
	m.HandleFunc("POST /api/rule-feeds/{id}/import", a.wrap(true, a.importFeed))
	m.HandleFunc("DELETE /api/rule-feeds/{id}", a.wrap(true, func(w http.ResponseWriter, r *http.Request, i identity) error {
		id, e := resourceID(r)
		if e != nil {
			return e
		}
		ctx := r.Context()
		e = a.change(ctx, func(tx pgx.Tx) error {
			if e := pinCommunityFollowers(ctx, tx, id); e != nil {
				return e
			}
			tag, e := tx.Exec(ctx, "DELETE FROM rule_feeds WHERE id=$1", id)
			if e != nil {
				return e
			}
			if tag.RowsAffected() == 0 {
				return apiError{404, "feed not found"}
			}
			return audit(ctx, tx, i.Username, "feed.deleted", strconv.FormatInt(id, 10))
		})
		if e != nil {
			return e
		}
		respond(w, 200, map[string]bool{"deleted": true})
		return nil
	}))
}

func init() { registerRoutes(feedAPI) }
