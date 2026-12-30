package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	cloudflareAutoModeOff   = "off"
	cloudflareAutoModeWatch = "watch"
	cloudflareAutoModeOn    = "on"

	cloudflareAutoReasonFlood          = "flood"
	cloudflareAutoReasonTemporaryBlock = "temporary_block"
	cloudflareAutoReasonClientRisk     = "client_risk"

	cloudflareAutoMinTTL       = time.Minute
	cloudflareAutoMaxTTL       = 24 * time.Hour
	cloudflareAutoFloodTTL     = 10 * time.Minute
	cloudflareAutoMaxPerHour   = 60
	cloudflareAutoMaxActive    = 1000
	cloudflareAutoListLimit    = 100
	cloudflareAutoSharedWarn   = "An IP address can be shared by many people, for example on a mobile network. Blocking it at Cloudflare blocks everyone using that address."
	cloudflareAutoUnconnected  = "connect Cloudflare before changing automatic blocks"
	cloudflareAutoModeStaleErr = "Cloudflare connection changed; reload before saving"
)

type cloudflareAutoCandidate struct {
	SiteID    int64
	Address   string
	Reason    string
	ExpiresAt time.Time
}

type cloudflareAutoBlockView struct {
	Address   string    `json:"address"`
	Reason    string    `json:"reason"`
	Sent      bool      `json:"sent"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

type cloudflareAutoBlockInput struct {
	Mode     string `json:"mode"`
	Revision int64  `json:"revision"`
}

func normalizeCloudflareAutoBlockMode(raw string) (string, error) {
	switch raw {
	case "", cloudflareAutoModeOff:
		return cloudflareAutoModeOff, nil
	case cloudflareAutoModeWatch:
		return cloudflareAutoModeWatch, nil
	case cloudflareAutoModeOn:
		return cloudflareAutoModeOn, nil
	default:
		return "", refused("mode must be off, watch or on", refusalProblem{Code: codeInvalidValue, Field: "mode", Received: raw, Allowed: []string{cloudflareAutoModeOff, cloudflareAutoModeWatch, cloudflareAutoModeOn}, Hint: "set mode to off, watch or on"})
	}
}

func cloudflareAutoReason(raw string) bool {
	switch raw {
	case cloudflareAutoReasonFlood, cloudflareAutoReasonTemporaryBlock, cloudflareAutoReasonClientRisk:
		return true
	default:
		return false
	}
}

func cloudflareAutoFloodSignals(signals []string) bool {
	for _, signal := range signals {
		switch signal {
		case "client_rate", "endpoint_rate", "fingerprint_rate":
			return true
		}
	}
	return false
}

// cloudflareAutoRefusal names the bounded refusal this request received from
// Block mode and when it ends. Observe-only matches and path-only temporary
// blocks produce no candidate.
func (f *requestFlow) cloudflareAutoRefusal(now time.Time) (string, time.Time, bool) {
	if f.temporaryBlocked {
		block := f.temporaryBlock
		if block != nil && len(block.SourceCIDRs) > 0 && block.ExpiresAt.After(now) {
			return cloudflareAutoReasonTemporaryBlock, block.ExpiresAt, true
		}
		return "", time.Time{}, false
	}
	if f.riskEnforced.action == riskActBlock && f.riskEnforced.remain > 0 {
		return cloudflareAutoReasonClientRisk, now.Add(f.riskEnforced.remain), true
	}
	if f.protectionBlocked && cloudflareAutoFloodSignals(f.signals) {
		return cloudflareAutoReasonFlood, now.Add(cloudflareAutoFloodTTL), true
	}
	return "", time.Time{}, false
}

// cloudflareAutoVisitor reports the visitor address of a request that
// arrived through a configured trusted Cloudflare proxy with a reliable
// identity. An edge block only affects traffic that arrives through
// Cloudflare, so a request that reached Aegis from outside the trusted
// proxies came directly and names no visitor.
func (f *requestFlow) cloudflareAutoVisitor() (netip.Addr, bool) {
	if f.policy == nil || !f.policy.behindCloudflare() || !f.reliableIdentity || !f.clientIP.IsValid() {
		return netip.Addr{}, false
	}
	if f.r == nil || !f.policy.trusts(transportPeer(f.r)) {
		return netip.Addr{}, false
	}
	return f.clientIP.Unmap(), true
}

// cloudflareAutoTarget reports whether this request's resolved visitor
// address may become an automatic edge block for its application: arrived
// through a configured trusted Cloudflare proxy, with a reliable identity, an
// enabled automatic mode, a public address and no shared-allowlist match.
func (f *requestFlow) cloudflareAutoTarget() (netip.Addr, bool) {
	addr, ok := f.cloudflareAutoVisitor()
	if !ok {
		return netip.Addr{}, false
	}
	edge := f.s.edgeBlocks[f.rt.site.ID]
	if edge == nil || edge.autoMode == "" || edge.autoMode == cloudflareAutoModeOff {
		return netip.Addr{}, false
	}
	if !suggestionAddressEligible(addr) || edge.allows(addr) {
		return netip.Addr{}, false
	}
	return addr, true
}

// cloudflareAutoCandidate derives the automatic edge block candidate for one
// completed request: only a real Block-mode refusal from an application behind
// a trusted Cloudflare proxy with a reliable visitor address, and never an
// address that is private, Cloudflare's own, or on the shared allowlist.
func (f *requestFlow) cloudflareAutoCandidate(now time.Time) (cloudflareAutoCandidate, bool) {
	addr, ok := f.cloudflareAutoTarget()
	if !ok {
		return cloudflareAutoCandidate{}, false
	}
	reason, expires, ok := f.cloudflareAutoRefusal(now)
	if !ok {
		return cloudflareAutoCandidate{}, false
	}
	return cloudflareAutoCandidate{SiteID: f.rt.site.ID, Address: addr.String(), Reason: reason, ExpiresAt: expires}, true
}

func (f *requestFlow) recordCloudflareAutoBlock(now time.Time) {
	candidate, ok := f.cloudflareAutoCandidate(now)
	if !ok {
		return
	}
	f.app.enqueueCloudflareAutoCandidate(candidate)
}

func (a *App) enqueueCloudflareAutoCandidate(candidate cloudflareAutoCandidate) {
	if a == nil || a.cloudflareAuto == nil {
		return
	}
	select {
	case a.cloudflareAuto <- candidate:
	default:
		dropped := a.cloudflareAutoDropped.Add(1)
		if dropped == 1 || dropped%100 == 0 {
			slog.Warn("Cloudflare automatic block candidate dropped; the queue is full", "dropped", dropped)
		}
	}
}

func (a *App) kickCloudflareSync() {
	if a == nil || a.cloudflareSyncKick == nil {
		return
	}
	select {
	case a.cloudflareSyncKick <- struct{}{}:
	default:
	}
}

// CloudflareAutoBlockWorker records automatic edge block candidates off the
// request path and removes expired records. Storage failures and a full queue
// are logged and dropped: Aegis keeps refusing the blocked traffic itself.
func (a *App) CloudflareAutoBlockWorker(ctx context.Context) {
	if !a.waitInitialized(ctx) {
		return
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		select {
		case candidate := <-a.cloudflareAuto:
			a.storeCloudflareAutoCandidate(ctx, candidate)
		case <-ticker.C:
			a.pruneCloudflareAutoBlocks(ctx)
		case <-ctx.Done():
			return
		}
	}
}

func (a *App) storeCloudflareAutoCandidate(ctx context.Context, candidate cloudflareAutoCandidate) {
	work, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	tx, e := a.db.Begin(work)
	if e != nil {
		slog.WarnContext(work, "Cloudflare automatic block could not be stored", "error", e)
		return
	}
	defer rollbackCloudflareTx(work, tx)
	changed, sent, e := writeCloudflareAutoCandidate(work, tx, a.active.Load(), candidate)
	if e != nil {
		slog.WarnContext(work, "Cloudflare automatic block could not be stored", "error", e)
		return
	}
	if e = tx.Commit(work); e != nil {
		slog.WarnContext(work, "Cloudflare automatic block could not be stored", "error", e)
		return
	}
	if changed && sent {
		a.kickCloudflareSync()
	}
}

type cloudflareAutoConnection struct {
	mode          string
	allows        []int64
	allowlistOnly bool
}

func readCloudflareAutoConnection(ctx context.Context, tx pgx.Tx) (cloudflareAutoConnection, bool, error) {
	var conn cloudflareAutoConnection
	e := tx.QueryRow(ctx, "SELECT auto_block_mode,allow_group_ids,allowlist_only FROM cloudflare_connections WHERE id FOR UPDATE").Scan(&conn.mode, &conn.allows, &conn.allowlistOnly)
	if errors.Is(e, pgx.ErrNoRows) {
		return conn, false, nil
	}
	return conn, e == nil, e
}

func cloudflareAutoCandidateAddress(candidate cloudflareAutoCandidate, now time.Time) (netip.Addr, time.Time, bool) {
	addr, ok := cloudflareAutoParseAddress(candidate.Address)
	if !ok || !suggestionAddressEligible(addr) {
		return netip.Addr{}, time.Time{}, false
	}
	expires := cloudflareAutoClampExpiry(candidate.ExpiresAt, now)
	if !expires.After(now) {
		return netip.Addr{}, time.Time{}, false
	}
	return addr, expires, true
}

func cloudflareAutoModeAccepts(conn cloudflareAutoConnection, candidate cloudflareAutoCandidate) bool {
	return conn.mode != cloudflareAutoModeOff && !conn.allowlistOnly && cloudflareAutoReason(candidate.Reason)
}

func writeCloudflareAutoCandidate(ctx context.Context, tx pgx.Tx, snap *snapshot, candidate cloudflareAutoCandidate) (bool, bool, error) {
	conn, ok, e := readCloudflareAutoConnection(ctx, tx)
	if e != nil || !ok {
		return false, false, e
	}
	if !cloudflareAutoModeAccepts(conn, candidate) {
		return false, false, nil
	}
	addr, expires, ok := cloudflareAutoCandidateAddress(candidate, time.Now())
	if !ok {
		return false, false, nil
	}
	excluded, e := cloudflareAutoExcluded(ctx, tx, snap, addr, conn.allows)
	if e != nil || excluded {
		return false, false, e
	}
	allowed, e := cloudflareAutoWithinLimits(ctx, tx, addr.String())
	if e != nil || !allowed {
		return false, false, e
	}
	sent := conn.mode == cloudflareAutoModeOn
	write := cloudflareAutoWrite{address: addr.String(), siteID: candidate.SiteID, reason: candidate.Reason, sent: sent, expires: expires}
	e = upsertCloudflareAutoBlock(ctx, tx, write)
	return e == nil, sent, e
}

func cloudflareAutoParseAddress(value string) (netip.Addr, bool) {
	addr, e := netip.ParseAddr(value)
	if e != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func cloudflareAutoClampExpiry(expires, now time.Time) time.Time {
	if expires.Before(now.Add(cloudflareAutoMinTTL)) {
		return now.Add(cloudflareAutoMinTTL)
	}
	if expires.After(now.Add(cloudflareAutoMaxTTL)) {
		return now.Add(cloudflareAutoMaxTTL)
	}
	return expires
}

// cloudflareAutoExcluded applies every safety boundary before an automatic
// entry is recorded: the owner's own addresses, the connection's shared
// allowlist and, for every selected application, its trusted proxies,
// exemptions and policy allowlists.
func cloudflareAutoExcluded(ctx context.Context, tx pgx.Tx, snap *snapshot, addr netip.Addr, allowGroups []int64) (bool, error) {
	owner, e := loadOwnerAddresses(ctx, tx)
	if e != nil {
		return false, e
	}
	if owner.contains(addr) || snapshotCloudflareAutoExcluded(snap, addr) {
		return true, nil
	}
	if len(allowGroups) == 0 {
		return false, nil
	}
	catalog, e := loadAddressCatalog(ctx, tx)
	if e != nil {
		return false, e
	}
	allowed, e := cloudflareSelectionPrefixes(catalog, addressSelection{GroupIDs: allowGroups}, "allow_group_ids")
	if e != nil {
		return false, e
	}
	return matchNetworkCIDR(allowed, addr) != "", nil
}

func snapshotCloudflareAutoExcluded(snap *snapshot, addr netip.Addr) bool {
	if snap == nil {
		return true
	}
	for site := range snap.edgeBlocks {
		if cloudflareAutoPolicyExcluded(snap.protection[site], addr) {
			return true
		}
		for _, binding := range snap.policyBindings[site] {
			if cloudflareAutoPolicyExcluded(binding.Protection, addr) {
				return true
			}
		}
	}
	return false
}

func cloudflareAutoPolicyExcluded(policy *protectionPolicy, addr netip.Addr) bool {
	if policy == nil {
		return false
	}
	if policy.trusts(addr) || matchesCIDRs(policy.floodExempt, addr) || matchesCIDRs(policy.botExempt, addr) {
		return true
	}
	return policy.network != nil && matchesCIDRs(policy.network.allowed, addr)
}

// cloudflareAutoWithinLimits decides whether one new address may be recorded.
// Expired entries are kept for an hour after they are created so the hourly
// count measures entries added, not entries still active; only rows that are
// both expired and older than that hour are pruned.
func cloudflareAutoWithinLimits(ctx context.Context, tx pgx.Tx, address string) (bool, error) {
	var existing bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM cloudflare_auto_blocks WHERE connection_id AND address=$1)", address).Scan(&existing); e != nil {
		return false, e
	}
	if existing {
		return true, nil
	}
	var hourly, active int
	if e := tx.QueryRow(ctx, "SELECT count(*) FILTER (WHERE created_at > now()-interval '1 hour'), count(*) FILTER (WHERE expires_at > now()) FROM cloudflare_auto_blocks WHERE connection_id").Scan(&hourly, &active); e != nil {
		return false, e
	}
	return hourly < cloudflareAutoMaxPerHour && active < cloudflareAutoMaxActive, nil
}

type cloudflareAutoWrite struct {
	address string
	siteID  int64
	reason  string
	sent    bool
	expires time.Time
}

func upsertCloudflareAutoBlock(ctx context.Context, tx pgx.Tx, write cloudflareAutoWrite) error {
	_, e := tx.Exec(ctx, "INSERT INTO cloudflare_auto_blocks(connection_id,address,site_id,reason,sent,expires_at,updated_at) VALUES(true,$1,$2,$3,$4,$5,now()) ON CONFLICT(connection_id,address) DO UPDATE SET expires_at=GREATEST(cloudflare_auto_blocks.expires_at,EXCLUDED.expires_at),sent=cloudflare_auto_blocks.sent OR EXCLUDED.sent,reason=EXCLUDED.reason,site_id=EXCLUDED.site_id,updated_at=now()", write.address, write.siteID, write.reason, write.sent, write.expires)
	return e
}

func (a *App) pruneCloudflareAutoBlocks(ctx context.Context) {
	work, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	tag, e := a.db.Exec(work, "DELETE FROM cloudflare_auto_blocks WHERE expires_at<=now() AND created_at<=now()-interval '1 hour'")
	if e != nil {
		slog.WarnContext(work, "expired Cloudflare automatic blocks could not be removed", "error", e)
		return
	}
	if tag.RowsAffected() > 0 {
		a.kickCloudflareSync()
	}
}

func (a *App) readCloudflareAutoBlocks(ctx context.Context, view *cloudflareConnectionView) error {
	rows, e := a.db.Query(ctx, "SELECT address,reason,sent,expires_at,created_at FROM cloudflare_auto_blocks WHERE connection_id AND expires_at>now() ORDER BY expires_at DESC,address LIMIT $1", cloudflareAutoListLimit)
	if e != nil {
		return e
	}
	defer rows.Close()
	view.AutoBlocks = []cloudflareAutoBlockView{}
	for rows.Next() {
		var row cloudflareAutoBlockView
		if e = rows.Scan(&row.Address, &row.Reason, &row.Sent, &row.ExpiresAt, &row.CreatedAt); e != nil {
			return e
		}
		view.AutoBlocks = append(view.AutoBlocks, row)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	return a.db.QueryRow(ctx, "SELECT count(*) FILTER (WHERE created_at > now()-interval '1 hour'), count(*) FILTER (WHERE expires_at > now()) FROM cloudflare_auto_blocks WHERE connection_id").Scan(&view.AutoBlockHourly, &view.AutoBlockActive)
}

func cloudflareAutoDefaults(view *cloudflareConnectionView) {
	view.AutoBlockMode = cloudflareAutoModeOff
	view.AutoBlocks = []cloudflareAutoBlockView{}
	view.AutoBlockMaxActive = cloudflareAutoMaxActive
	view.AutoBlockMaxPerHour = cloudflareAutoMaxPerHour
	view.AutoBlockWarning = cloudflareAutoSharedWarn
}

func (a *App) saveCloudflareAutoBlocks(w http.ResponseWriter, r *http.Request, actor identity) error {
	var input cloudflareAutoBlockInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	mode, e := normalizeCloudflareAutoBlockMode(input.Mode)
	if e != nil {
		return e
	}
	ctx := r.Context()
	if e = a.change(ctx, func(tx pgx.Tx) error { return a.writeCloudflareAutoBlockMode(ctx, tx, mode, input.Revision, actor) }); e != nil {
		return e
	}
	if e = a.syncCloudflareAfterAutoMode(ctx, actor.Username, mode); e != nil {
		slog.WarnContext(ctx, "Cloudflare automatic blocks saved but the list is not synced; Aegis keeps blocking locally", "error", e)
	}
	return a.respondCloudflareConnectionView(ctx, w)
}

func (a *App) writeCloudflareAutoBlockMode(ctx context.Context, tx pgx.Tx, mode string, revision int64, actor identity) error {
	var stored int64
	e := tx.QueryRow(ctx, "SELECT revision FROM cloudflare_connections WHERE id FOR UPDATE").Scan(&stored)
	if errors.Is(e, pgx.ErrNoRows) {
		return refusedAt(409, cloudflareAutoUnconnected, refusalProblem{Code: codePrecondition, Field: "connection", Hint: "connect Cloudflare before changing automatic blocks"})
	}
	if e != nil {
		return e
	}
	if stored != revision {
		return apiError{409, cloudflareAutoModeStaleErr}
	}
	if _, e = tx.Exec(ctx, "UPDATE cloudflare_connections SET auto_block_mode=$1,revision=revision+1,updated_at=now() WHERE id", mode); e != nil {
		return e
	}
	if e = clearCloudflareAutoModeRows(ctx, tx, mode); e != nil {
		return e
	}
	return audit(ctx, tx, actor.Username, "cloudflare.auto_blocks.saved", "cloudflare")
}

func clearCloudflareAutoModeRows(ctx context.Context, tx pgx.Tx, mode string) error {
	if mode == cloudflareAutoModeOff {
		_, e := tx.Exec(ctx, "DELETE FROM cloudflare_auto_blocks WHERE connection_id")
		return e
	}
	if mode == cloudflareAutoModeWatch {
		_, e := tx.Exec(ctx, "UPDATE cloudflare_auto_blocks SET sent=false,updated_at=now() WHERE connection_id")
		return e
	}
	return nil
}

func (a *App) syncCloudflareAfterAutoMode(ctx context.Context, actor, mode string) error {
	var listID string
	var rows bool
	if e := a.db.QueryRow(ctx, "SELECT list_id,EXISTS(SELECT 1 FROM cloudflare_auto_blocks WHERE connection_id) FROM cloudflare_connections WHERE id").Scan(&listID, &rows); e != nil {
		return e
	}
	if mode != cloudflareAutoModeOn && listID == "" && !rows {
		return nil
	}
	return a.syncCloudflareBlocklist(ctx, actor)
}

func cloudflareEdgeAutoAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("PUT /api/cloudflare/auto-blocks", a.wrap(true, a.saveCloudflareAutoBlocks))
}

func init() { registerRoutes(cloudflareEdgeAutoAPI) }
