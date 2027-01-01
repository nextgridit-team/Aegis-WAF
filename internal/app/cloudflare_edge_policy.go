package app

import (
	"context"
	"errors"
	"net/netip"
	"sort"

	"github.com/jackc/pgx/v5"
)

// edgeBlockPolicy is the per-application blocklist Aegis enforces itself so
// blocks stay active when Cloudflare cannot be reached.
type edgeBlockPolicy struct {
	blocked, allowed []netip.Prefix
	allowlistOnly    bool
	// autoMode is the Cloudflare connection's automatic block mode (off,
	// watch or on); empty means off. It rides on this compiled per-site
	// policy because the blocklist, the allowlist and automatic blocks share
	// the same selected applications and connection.
	autoMode string
}

type edgeBlockSettings struct {
	Blocked       []string
	Allowed       []string
	AllowlistOnly bool
	AutoMode      string
}

func compileEdgeBlockPolicy(settings edgeBlockSettings) (*edgeBlockPolicy, error) {
	if len(settings.Blocked)+len(settings.Allowed) > 2*cloudflareMaxEntries {
		return nil, cloudflareTooManyEntries()
	}
	blocked, e := edgeBlockPrefixes(settings.Blocked)
	if e != nil {
		return nil, e
	}
	allowed, e := edgeBlockPrefixes(settings.Allowed)
	if e != nil {
		return nil, e
	}
	if settings.AllowlistOnly && len(allowed) == 0 {
		return nil, refused("allowlist-only mode needs at least one allowlist entry", refusalProblem{Code: codeMissingField, Field: "allow_group_ids", Hint: "select at least one allowlist group"})
	}
	mode, e := normalizeCloudflareAutoBlockMode(settings.AutoMode)
	if e != nil {
		return nil, e
	}
	return &edgeBlockPolicy{blocked: blocked, allowed: allowed, allowlistOnly: settings.AllowlistOnly, autoMode: mode}, nil
}

// allows reports whether addr is on the connection's shared allowlist, which
// always wins over a block and over an automatic edge block.
func (p *edgeBlockPolicy) allows(ip netip.Addr) bool {
	if p == nil || !ip.IsValid() {
		return false
	}
	return matchesCIDRs(p.allowed, ip.Unmap())
}

func edgeBlockPrefixes(values []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		p, e := parseCloudflarePrefix(value)
		if e != nil {
			return nil, e
		}
		out = append(out, p)
	}
	return out, nil
}

// evaluate returns the block decision for one resolved client address. An
// allowlist address is never blocked; in allowlist-only mode every other
// address is blocked.
func (p *edgeBlockPolicy) evaluate(ip netip.Addr) networkAccessResult {
	if p == nil || !ip.IsValid() {
		return networkAccessResult{}
	}
	addr := ip.Unmap()
	if matchNetworkCIDR(p.allowed, addr) != "" {
		return networkAccessResult{}
	}
	if p.allowlistOnly {
		return networkAccessResult{Decision: "cloudflare_allowlist_block", Mode: "block", WouldBlock: true, Blocked: true}
	}
	if cidr := matchNetworkCIDR(p.blocked, addr); cidr != "" {
		return networkAccessResult{Decision: "cloudflare_block", Mode: "block", CIDR: cidr, WouldBlock: true, Blocked: true}
	}
	return networkAccessResult{}
}

func (a *App) loadCloudflareEdgePolicy(ctx context.Context, tx pgx.Tx, next *snapshot) error {
	var blocks, allows []int64
	var allowlistOnly bool
	var autoMode string
	e := tx.QueryRow(ctx, "SELECT block_group_ids,allow_group_ids,allowlist_only,auto_block_mode FROM cloudflare_connections WHERE id").Scan(&blocks, &allows, &allowlistOnly, &autoMode)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	sites, e := cloudflarePolicySites(ctx, tx)
	if e != nil {
		return e
	}
	if len(sites) == 0 || !cloudflareEdgePolicyActive(blocks, allowlistOnly, autoMode) {
		return nil
	}
	policy, e := cloudflareEdgePolicyFromGroups(ctx, tx, cloudflareBlocklistSettings{BlockGroupIDs: blocks, AllowGroupIDs: allows, AllowlistOnly: allowlistOnly})
	if e != nil {
		return e
	}
	policy.autoMode = autoMode
	if next.edgeBlocks == nil {
		next.edgeBlocks = map[int64]*edgeBlockPolicy{}
	}
	for _, site := range sites {
		next.edgeBlocks[site] = policy
	}
	return nil
}

// cloudflareEdgePolicyActive reports whether the connection needs one compiled
// per-site edge policy: a static blocklist, allowlist-only mode or an enabled
// automatic block mode.
func cloudflareEdgePolicyActive(blocks []int64, allowlistOnly bool, autoMode string) bool {
	return len(blocks) > 0 || allowlistOnly || autoMode != cloudflareAutoModeOff
}

func cloudflarePolicySites(ctx context.Context, tx pgx.Tx) ([]int64, error) {
	rows, e := tx.Query(ctx, "SELECT site_id FROM cloudflare_applications ORDER BY site_id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if e = rows.Scan(&id); e != nil {
			return nil, e
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func cloudflareEdgePolicyFromGroups(ctx context.Context, tx pgx.Tx, settings cloudflareBlocklistSettings) (*edgeBlockPolicy, error) {
	catalog, e := loadAddressCatalog(ctx, tx)
	if e != nil {
		return nil, e
	}
	blocked, e := cloudflareSelectionPrefixes(catalog, addressSelection{GroupIDs: settings.BlockGroupIDs}, "block_group_ids")
	if e != nil {
		return nil, e
	}
	allowed, e := cloudflareSelectionPrefixes(catalog, addressSelection{GroupIDs: settings.AllowGroupIDs}, "allow_group_ids")
	if e != nil {
		return nil, e
	}
	entries, e := cloudflareListEntries(cloudflarePrefixSelection{Blocked: blocked, Allowed: allowed, AllowlistOnly: settings.AllowlistOnly})
	if e != nil {
		return nil, e
	}
	sort.Strings(entries)
	if settings.AllowlistOnly {
		return compileEdgeBlockPolicy(edgeBlockSettings{Allowed: entries, AllowlistOnly: true})
	}
	return compileEdgeBlockPolicy(edgeBlockSettings{Blocked: entries})
}

// init registers the Cloudflare edge policy section after protection and
// before the sections that read the compiled policy.
func init() { registerSnapshotSection(55, "cloudflare edge policy", (*App).loadCloudflareEdgePolicy) }
