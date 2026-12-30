package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

const (
	minTemporaryBlockSeconds    = 60
	maxTemporaryBlockSeconds    = 86400
	maxTemporaryBlockCIDRs      = 16
	maxTemporaryBlockPathPrefix = 1024
	maxTemporaryBlockReason     = 500
	maxActiveTemporaryBlocks    = 20
)

// temporaryBlockInput is the POST /api/temporary-blocks payload. A block
// matches when every supplied condition matches: each source CIDR is an OR
// set, and path_prefix narrows by normalized path prefix. At least one
// condition must be present so a request never means "block everything" by
// accident.
type temporaryBlockInput struct {
	SiteID      int64    `json:"site_id"`
	SourceCIDRs []string `json:"source_cidrs,omitempty"`
	PathPrefix  string   `json:"path_prefix,omitempty"`
	TTLSeconds  int      `json:"ttl_seconds"`
	Reason      string   `json:"reason"`
}

// temporaryBlockView is the management read shape. Status is derived from
// the row's cancellation and expiry timestamps; remaining_seconds is nonzero
// only while the block is active.
type temporaryBlockView struct {
	ID               int64      `json:"id"`
	SiteID           int64      `json:"site_id"`
	SourceCIDRs      []string   `json:"source_cidrs"`
	PathPrefix       string     `json:"path_prefix"`
	Reason           string     `json:"reason"`
	CreatedBy        string     `json:"created_by"`
	CreatedAt        time.Time  `json:"created_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
	CancelledAt      *time.Time `json:"cancelled_at,omitempty"`
	CancelledBy      string     `json:"cancelled_by,omitempty"`
	Status           string     `json:"status"`
	RemainingSeconds int64      `json:"remaining_seconds"`
}

// compiledTemporaryBlock is the request-path form loaded into the snapshot.
type compiledTemporaryBlock struct {
	ExpiresAt   time.Time
	SourceCIDRs []netip.Prefix
	PathPrefix  string
	ID, SiteID  int64
}

// normalizeTemporaryBlockInput validates one create payload and returns the
// normalized copy used for storage: CIDRs are masked and deduplicated, the
// path prefix is kept in its saved spelling for normalized comparison, and
// the reason is trimmed.
func normalizeTemporaryBlockInput(in temporaryBlockInput) (temporaryBlockInput, error) {
	if e := validateTemporaryBlockSite(in.SiteID, in.TTLSeconds); e != nil {
		return in, e
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if e := validateTemporaryBlockText(in.Reason, in.PathPrefix); e != nil {
		return in, e
	}
	cidrs, e := normalizeTemporaryCIDRs(in.SourceCIDRs)
	if e != nil {
		return in, e
	}
	in.SourceCIDRs = cidrs
	if len(in.SourceCIDRs) == 0 && in.PathPrefix == "" {
		return in, refused("provide at least one source CIDR or a path prefix", refusalProblem{Code: codeMissingField, Field: "source_cidrs", Hint: "supply at least one source_cidrs entry or a path_prefix"})
	}
	return in, nil
}

func validateTemporaryBlockSite(site int64, ttl int) error {
	if site < 1 {
		return refused("site_id is required", refusalProblem{Code: codeMissingField, Field: "site_id", Received: site, Hint: "set site_id to the application the block applies to"})
	}
	if ttl < minTemporaryBlockSeconds || ttl > maxTemporaryBlockSeconds {
		return refused(fmt.Sprintf("ttl_seconds must be between %d and %d", minTemporaryBlockSeconds, maxTemporaryBlockSeconds), refusalProblem{Code: codeOutOfRange, Field: "ttl_seconds", Received: ttl, Limit: rangeLimit(minTemporaryBlockSeconds, maxTemporaryBlockSeconds), Hint: fmt.Sprintf("use ttl_seconds between %d and %d", minTemporaryBlockSeconds, maxTemporaryBlockSeconds)})
	}
	return nil
}

func validateTemporaryBlockText(reason, pathPrefix string) error {
	if reason == "" || len(reason) > maxTemporaryBlockReason || containsNUL(reason) || !utf8.ValidString(reason) {
		return refused(fmt.Sprintf("provide a reason of 1–%d readable bytes", maxTemporaryBlockReason), refusalProblem{Code: codeInvalidValue, Field: "reason", Limit: maxLimit(maxTemporaryBlockReason, "bytes"), Hint: fmt.Sprintf("give a readable reason of 1–%d bytes", maxTemporaryBlockReason)})
	}
	if len(pathPrefix) > maxTemporaryBlockPathPrefix || (pathPrefix != "" && !strings.HasPrefix(pathPrefix, "/")) || containsNUL(pathPrefix) || !utf8.ValidString(pathPrefix) {
		return refused(fmt.Sprintf("path_prefix must start with / and fit %d bytes", maxTemporaryBlockPathPrefix), refusalProblem{Code: codeInvalidValue, Field: "path_prefix", Received: pathPrefix, Limit: maxLimit(maxTemporaryBlockPathPrefix, "bytes"), Hint: fmt.Sprintf("start path_prefix with / and fit %d readable bytes", maxTemporaryBlockPathPrefix)})
	}
	return nil
}

// normalizeTemporaryCIDRs validates and normalizes the source list. An empty
// list is allowed (path-only blocks); a non-empty list is capped and sorted
// in input order with duplicates removed.
func normalizeTemporaryCIDRs(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	if len(raw) > maxTemporaryBlockCIDRs {
		return nil, refused(fmt.Sprintf("at most %d source CIDRs are allowed", maxTemporaryBlockCIDRs), refusalProblem{Code: codeTooMany, Field: "source_cidrs", Received: len(raw), Limit: maxLimit(maxTemporaryBlockCIDRs, "CIDRs"), Hint: fmt.Sprintf("list at most %d source CIDRs", maxTemporaryBlockCIDRs)})
	}
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for n, value := range raw {
		if len(value) > 128 {
			return nil, refused("invalid source CIDR", refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("source_cidrs[%d]", n), Limit: maxLimit(128, "bytes"), Hint: "use IPv4 or IPv6 addresses or CIDRs without zones"})
		}
		prefix, e := parseTemporaryPrefix(value)
		if e != nil {
			return nil, refused("invalid source CIDR", refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("source_cidrs[%d]", n), Received: value, Hint: "use IPv4 or IPv6 addresses or CIDRs without zones"})
		}
		text := prefix.String()
		if !seen[text] {
			seen[text] = true
			out = append(out, text)
		}
	}
	return out, nil
}

// parseTemporaryPrefix parses one CIDR or bare address and normalizes mapped
// IPv4 prefixes to plain IPv4, matching the exemption-list parser and the rule
// compiler's client_ip condition semantics. A bare address is its host prefix.
func parseTemporaryPrefix(value string) (netip.Prefix, error) {
	prefix, e := netip.ParsePrefix(value)
	if e != nil {
		ip, err := netip.ParseAddr(value)
		if err != nil {
			return netip.Prefix{}, err
		}
		if ip.Zone() != "" {
			return netip.Prefix{}, errors.New("address zone is not allowed")
		}
		ip = ip.Unmap()
		prefix = netip.PrefixFrom(ip, ip.BitLen())
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, errors.New("mapped IPv4 prefix is too broad")
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), nil
}

func compileTemporaryBlock(id, site int64, cidrs []string, pathPrefix string, expires time.Time) (compiledTemporaryBlock, error) {
	block := compiledTemporaryBlock{ID: id, SiteID: site, ExpiresAt: expires}
	for _, value := range cidrs {
		prefix, e := parseTemporaryPrefix(value)
		if e != nil {
			return block, fmt.Errorf("temporary block %d: invalid source CIDR", id)
		}
		block.SourceCIDRs = append(block.SourceCIDRs, prefix)
	}
	if pathPrefix != "" {
		block.PathPrefix = matchPath(pathPrefix)
	}
	return block, nil
}

// matches reports whether one request matches this block at now. The second
// result notes that a path condition could not be decided (for example
// metadata without a captured path), which simulation treats as unknown.
func (b compiledTemporaryBlock) matches(ip netip.Addr, path Fact, now time.Time) (bool, bool) {
	if !now.Before(b.ExpiresAt) {
		return false, false
	}
	if len(b.SourceCIDRs) > 0 {
		if !ip.IsValid() {
			return false, true
		}
		if !matchesCIDRs(b.SourceCIDRs, ip.Unmap()) {
			return false, false
		}
	}
	if b.PathPrefix != "" {
		if path.State != "present" || len(path.Values) == 0 {
			return false, true
		}
		if !strings.HasPrefix(matchPath(path.Values[0]), b.PathPrefix) {
			return false, false
		}
	}
	return true, false
}

// loadTemporaryBlocks compiles every active, unexpired overlay row into the
// snapshot. Expiry is rechecked on the request path so a block stops matching
// at its exact TTL even before the next refresh or expiry sweep.
func loadTemporaryBlocks(ctx context.Context, tx pgx.Tx, s *snapshot) error {
	s.temporaryBlocks = map[int64][]compiledTemporaryBlock{}
	rows, e := tx.Query(ctx, "SELECT id,site_id,source_cidrs,path_prefix,expires_at FROM temporary_blocks WHERE cancelled_at IS NULL AND expires_at>now() ORDER BY id")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var id, site int64
		var cidrs []string
		var prefix string
		var expires time.Time
		if e = rows.Scan(&id, &site, &cidrs, &prefix, &expires); e != nil {
			return e
		}
		block, e := compileTemporaryBlock(id, site, cidrs, prefix, expires)
		if e != nil {
			return e
		}
		s.temporaryBlocks[site] = append(s.temporaryBlocks[site], block)
	}
	return rows.Err()
}

// evaluateTemporaryBlock applies the application's temporary overlay after
// client identity and policy resolution. The overlay is independent of any
// assigned policy: it blocks matched application traffic whatever policy is
// selected, while the management listener never runs this path.
func (f *requestFlow) evaluateTemporaryBlock() {
	blocks := f.s.temporaryBlocks[f.rt.site.ID]
	if len(blocks) == 0 {
		return
	}
	path := Fact{State: "present", Values: []string{f.r.URL.Path}}
	now := time.Now()
	for _, block := range blocks {
		if matched, _ := block.matches(f.clientIP, path, now); matched {
			f.temporaryBlocked = true
			matchedBlock := block
			f.temporaryBlock = &matchedBlock
			f.signals = append(f.signals, "temporary_block")
			return
		}
	}
}

// temporaryBlockMatchesPath reports whether any active overlay for a site
// matches a simulation metadata evaluation, so offline simulation can prove
// blocks and allows without touching live policy definitions.
func temporaryBlockMatchesPath(blocks []compiledTemporaryBlock, ip netip.Addr, get func(string, string) Fact, now time.Time) (bool, bool) {
	matched, unknown := temporaryBlockHit(blocks, ip, get, now)
	return matched != nil, unknown
}

// temporaryBlockHit returns the first active overlay that matches the
// request, plus whether any other overlay could not be decided from the facts.
func temporaryBlockHit(blocks []compiledTemporaryBlock, ip netip.Addr, get func(string, string) Fact, now time.Time) (*compiledTemporaryBlock, bool) {
	path := get("path", "")
	unknown := false
	for n := range blocks {
		matched, uncertain := blocks[n].matches(ip, path, now)
		if matched {
			return &blocks[n], false
		}
		if uncertain {
			unknown = true
		}
	}
	return nil, unknown
}

// applyTemporaryBlock evaluates the application's temporary block overlay for
// a request decision explanation or simulation payload. It sits after the
// application access gate and before the policy layers, matching the live
// request path's evaluateTemporaryBlock stage: a matched block answers 403
// whatever policy is selected, and a path condition the evidence cannot
// decide is reported unknown.
func (b *decisionBuilder) applyTemporaryBlock() bool {
	blocks := b.ev.snapshot.temporaryBlocks[b.ev.route.site.ID]
	if len(blocks) == 0 {
		return false
	}
	get := func(field, _ string) Fact {
		if field == "path" && b.ev.pathKnown {
			return Fact{State: "present", Values: []string{b.ev.path}}
		}
		return Fact{State: "missing"}
	}
	matched, uncertain := temporaryBlockHit(blocks, b.ev.clientIP, get, time.Now())
	if matched != nil {
		b.addLayer(explainLayer{Layer: "temporary_block", Outcome: "block", Reason: "temporary_block"})
		b.addTemporaryBlockMatches(matched)
		b.addBlock("temporary_block", "temporary_block", http.StatusForbidden)
		return true
	}
	if uncertain {
		b.addLayer(explainLayer{Layer: "temporary_block", Outcome: "unknown", Reason: "path_unknown"})
		b.addUnknown("temporary_block", "the request path is not available to decide the block condition")
	}
	return false
}

func (b *decisionBuilder) addTemporaryBlockMatches(block *compiledTemporaryBlock) {
	if len(block.SourceCIDRs) > 0 || block.PathPrefix == "" {
		b.addMatched(explainMatch{Field: "client_ip"})
	}
	if block.PathPrefix != "" {
		b.addMatched(explainMatch{Field: "path", Op: "prefix"})
	}
}

func temporaryBlockAuditResource(id, site int64) string {
	return fmt.Sprintf("temporary_block:%d site:%d", id, site)
}

func temporaryBlockRequireSite(ctx context.Context, tx pgx.Tx, site int64) error {
	var exists bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sites WHERE id=$1)", site).Scan(&exists); e != nil {
		return e
	}
	if !exists {
		return refusedAt(404, "site not found", refusalProblem{Code: codeNotFound, Field: "site_id", Received: site, Hint: "set site_id to an existing application id from GET /api/sites"})
	}
	return nil
}

// temporaryBlockAgentPolicy applies a tighten-only key's caps to a new block:
// its lifetime is bounded by the key's exclusion cap (when set), and its
// active blocks count against the key's active-block cap.
func (a *App) temporaryBlockAgentPolicy(ctx context.Context, tx pgx.Tx, i identity, in temporaryBlockInput) error {
	if !i.TightenOnly {
		return nil
	}
	if i.AgentCaps.MaxExclusionSeconds > 0 && in.TTLSeconds > i.AgentCaps.MaxExclusionSeconds {
		message := fmt.Sprintf("this key may place blocks of at most %d seconds", i.AgentCaps.MaxExclusionSeconds)
		a.auditTightenRefusal(ctx, i.Username, message)
		return refused(message, refusalProblem{Code: codeCapExceeded, Field: "ttl_seconds", Received: in.TTLSeconds, Limit: maxLimit(i.AgentCaps.MaxExclusionSeconds, "seconds"), Hint: fmt.Sprintf("use ttl_seconds at most %d", i.AgentCaps.MaxExclusionSeconds)})
	}
	if i.AgentCaps.MaxActiveBlocks <= 0 {
		return nil
	}
	var ownRules, ownEmergency int
	var e error
	ownBlocks, e := a.agentActiveTemporaryBlockCount(ctx, tx, i.Username)
	if e != nil {
		return e
	}
	if ownRules, e = agentActiveBlockCount(ctx, tx, i.Username); e != nil {
		return e
	}
	if ownEmergency, e = agentActiveEmergencyRuleCount(ctx, tx, i.Username); e != nil {
		return e
	}
	if ownBlocks+ownRules+ownEmergency >= i.AgentCaps.MaxActiveBlocks {
		message := fmt.Sprintf("this key may keep at most %d active blocking rules", i.AgentCaps.MaxActiveBlocks)
		a.auditTightenRefusal(ctx, i.Username, message)
		return refused(message, refusalProblem{Code: codeCapExceeded, Limit: maxLimit(i.AgentCaps.MaxActiveBlocks, "active blocking rules"), Hint: "cancel one of this key's active blocking entries before adding another"})
	}
	return nil
}

// createTemporaryBlock handles POST /api/temporary-blocks.
func (a *App) createTemporaryBlock(w http.ResponseWriter, r *http.Request, i identity) error {
	var in temporaryBlockInput
	if e := decode(w, r, &in); e != nil {
		return e
	}
	normalized, e := normalizeTemporaryBlockInput(in)
	if e != nil {
		return e
	}
	var id int64
	var expires time.Time
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		if e := temporaryBlockRequireSite(ctx, tx, normalized.SiteID); e != nil {
			return e
		}
		if e := a.temporaryBlockAgentPolicy(ctx, tx, i, normalized); e != nil {
			return e
		}
		var active int
		if e := tx.QueryRow(ctx, "SELECT count(*) FROM temporary_blocks WHERE site_id=$1 AND cancelled_at IS NULL AND expires_at>now()", normalized.SiteID).Scan(&active); e != nil {
			return e
		}
		if active >= maxActiveTemporaryBlocks {
			return refusedAt(409, fmt.Sprintf("temporary block limit reached for this application (%d active)", maxActiveTemporaryBlocks), refusalProblem{Code: codeTooMany, Field: "site_id", Received: normalized.SiteID, Limit: maxLimit(maxActiveTemporaryBlocks, "active blocks"), Hint: "cancel an active temporary block or wait for one to expire"})
		}
		if e := tx.QueryRow(ctx, "INSERT INTO temporary_blocks(site_id,source_cidrs,path_prefix,reason,created_by,expires_at) VALUES($1,$2,$3,$4,$5,now()+$6::integer*interval '1 second') RETURNING id,expires_at", normalized.SiteID, normalized.SourceCIDRs, normalized.PathPrefix, normalized.Reason, i.Username, normalized.TTLSeconds).Scan(&id, &expires); e != nil {
			return e
		}
		return audit(ctx, tx, i.Username, "temporary_block.created", temporaryBlockAuditResource(id, normalized.SiteID))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"id": id, "site_id": normalized.SiteID, "expires_at": expires, "status": "active"})
	return nil
}

// listTemporaryBlocks handles GET /api/temporary-blocks with an optional
// site_id filter. Rows are newest first; active blocks sort ahead of ended
// history so the dashboard's first rows are the ones still in effect.
func (a *App) listTemporaryBlocks(w http.ResponseWriter, r *http.Request, _ identity) error {
	query := `SELECT id,site_id,source_cidrs,path_prefix,reason,created_by,created_at,expires_at,cancelled_at,cancelled_by,CASE WHEN cancelled_at IS NOT NULL THEN 'cancelled' WHEN expires_at<=now() THEN 'expired' ELSE 'active' END AS status,CASE WHEN cancelled_at IS NULL AND expires_at>now() THEN GREATEST(0,EXTRACT(EPOCH FROM (expires_at-now()))::bigint) ELSE 0 END AS remaining_seconds FROM temporary_blocks`
	args := []any{}
	if raw := r.URL.Query().Get("site_id"); raw != "" {
		site, e := strconv.ParseInt(raw, 10, 64)
		if e != nil || site < 1 {
			return invalid("site_id must be a positive integer")
		}
		query += " WHERE site_id=$1"
		args = append(args, site)
	}
	query += " ORDER BY (cancelled_at IS NULL AND expires_at>now()) DESC, created_at DESC, id DESC LIMIT 200"
	rows, e := a.db.Query(r.Context(), query, args...)
	if e != nil {
		return e
	}
	defer rows.Close()
	out := []temporaryBlockView{}
	for rows.Next() {
		var v temporaryBlockView
		if e = rows.Scan(&v.ID, &v.SiteID, &v.SourceCIDRs, &v.PathPrefix, &v.Reason, &v.CreatedBy, &v.CreatedAt, &v.ExpiresAt, &v.CancelledAt, &v.CancelledBy, &v.Status, &v.RemainingSeconds); e != nil {
			return e
		}
		if v.SourceCIDRs == nil {
			v.SourceCIDRs = []string{}
		}
		out = append(out, v)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	respond(w, 200, out)
	return nil
}

// cancelTemporaryBlock handles POST /api/temporary-blocks/{id}/cancel. The
// row stays as audit history; only an active block can be cancelled.
func (a *App) cancelTemporaryBlock(w http.ResponseWriter, r *http.Request, i identity) error {
	var body struct{}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var site int64
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		var cancelErr error
		site, cancelErr = a.cancelTemporaryBlockTx(ctx, tx, i, id)
		return cancelErr
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"id": id, "site_id": site, "status": "cancelled"})
	return nil
}

func (a *App) cancelTemporaryBlockTx(ctx context.Context, tx pgx.Tx, i identity, id int64) (int64, error) {
	var site int64
	var createdBy string
	var cancelledAt *time.Time
	var expires time.Time
	e := tx.QueryRow(ctx, "SELECT site_id,created_by,cancelled_at,expires_at FROM temporary_blocks WHERE id=$1 FOR UPDATE", id).Scan(&site, &createdBy, &cancelledAt, &expires)
	if errors.Is(e, pgx.ErrNoRows) {
		return site, refusedAt(404, "temporary block not found", refusalProblem{Code: codeNotFound, Field: "id", Received: id, Hint: "list temporary blocks to find a current block id"})
	}
	if e != nil {
		return site, e
	}
	if i.TightenOnly && createdBy != i.Username {
		a.auditTightenRefusal(ctx, i.Username, "tighten-only keys may only cancel their own temporary blocks")
		return site, refused("tighten-only keys may only cancel their own temporary blocks", refusalProblem{Code: codeTightenOnly, Field: "id", Received: id, Hint: "cancel a temporary block this key created"})
	}
	if cancelledAt != nil || !time.Now().Before(expires) {
		return site, refusedAt(409, "temporary block is not active", refusalProblem{Code: codeConflict, Field: "id", Received: id, Hint: "only an active temporary block can be cancelled"})
	}
	if _, e = tx.Exec(ctx, "UPDATE temporary_blocks SET cancelled_at=now(),cancelled_by=$2 WHERE id=$1", id, i.Username); e != nil {
		return site, e
	}
	return site, audit(ctx, tx, i.Username, "temporary_block.cancelled", temporaryBlockAuditResource(id, site))
}

// expireTemporaryBlocks records one audit event for each newly expired block
// and bumps config_version so snapshots drop it. The UPDATE predicate makes
// the sweep idempotent across replicas: only one transaction wins each row.
type expiredTemporaryBlock struct{ id, site int64 }

func (a *App) expireTemporaryBlocks(ctx context.Context) (int, error) {
	var due bool
	if e := a.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM temporary_blocks WHERE cancelled_at IS NULL AND expired_audited_at IS NULL AND expires_at<=now())").Scan(&due); e != nil || !due {
		return 0, e
	}
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return 0, e
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			slog.WarnContext(ctx, "temporary block expiry rollback failed", "error", err)
		}
	}()
	count, e := a.recordExpiredTemporaryBlocks(ctx, tx)
	if e != nil || count == 0 {
		return 0, e
	}
	if e = tx.Commit(ctx); e != nil {
		return 0, e
	}
	return count, nil
}

func (a *App) recordExpiredTemporaryBlocks(ctx context.Context, tx pgx.Tx) (int, error) {
	if _, e := tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return 0, e
	}
	expired, e := a.collectExpiredTemporaryBlocks(ctx, tx)
	if e != nil || len(expired) == 0 {
		return 0, e
	}
	for _, item := range expired {
		if e = audit(ctx, tx, "system", "temporary_block.expired", temporaryBlockAuditResource(item.id, item.site)); e != nil {
			return 0, e
		}
	}
	if _, e = tx.Exec(ctx, "UPDATE config_version SET version=version+1 WHERE id"); e != nil {
		return 0, e
	}
	return len(expired), nil
}

func (a *App) collectExpiredTemporaryBlocks(ctx context.Context, tx pgx.Tx) ([]expiredTemporaryBlock, error) {
	rows, e := tx.Query(ctx, "UPDATE temporary_blocks SET expired_audited_at=now() WHERE cancelled_at IS NULL AND expired_audited_at IS NULL AND expires_at<=now() RETURNING id,site_id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	expired := []expiredTemporaryBlock{}
	for rows.Next() {
		var item expiredTemporaryBlock
		if e = rows.Scan(&item.id, &item.site); e != nil {
			return nil, e
		}
		expired = append(expired, item)
	}
	return expired, rows.Err()
}

func temporaryBlockAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/temporary-blocks", a.wrap(true, a.listTemporaryBlocks))
	m.HandleFunc("POST /api/temporary-blocks", a.wrap(true, a.createTemporaryBlock))
	m.HandleFunc("POST /api/temporary-blocks/{id}/cancel", a.wrap(true, a.cancelTemporaryBlock))
}

func init() { registerRoutes(temporaryBlockAPI) }

// temporaryBlockJSON returns the cached form used by the sealed snapshot.
func temporaryBlockJSON(block compiledTemporaryBlock) cachedTemporaryBlock {
	out := cachedTemporaryBlock{ID: block.ID, SiteID: block.SiteID, PathPrefix: block.PathPrefix, ExpiresAt: block.ExpiresAt}
	for _, prefix := range block.SourceCIDRs {
		out.SourceCIDRs = append(out.SourceCIDRs, prefix.String())
	}
	return out
}

// restoreTemporaryBlock converts one cached overlay row back to the compiled
// form.
func restoreTemporaryBlock(c cachedTemporaryBlock) (compiledTemporaryBlock, error) {
	if c.ID < 1 || c.SiteID < 1 || len(c.SourceCIDRs) > maxTemporaryBlockCIDRs || len(c.PathPrefix) > maxTemporaryBlockPathPrefix {
		return compiledTemporaryBlock{}, errors.New("invalid cached temporary block")
	}
	if c.PathPrefix != "" && !strings.HasPrefix(c.PathPrefix, "/") {
		return compiledTemporaryBlock{}, errors.New("invalid cached temporary block path")
	}
	return compileTemporaryBlock(c.ID, c.SiteID, c.SourceCIDRs, c.PathPrefix, c.ExpiresAt)
}

func init() { registerSnapshotSection(80, "temporary blocks", appSnapshotSection(loadTemporaryBlocks)) }
