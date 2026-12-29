package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"sort"
	"strconv"

	"github.com/jackc/pgx/v5"
)

const (
	cloudflareMaxGroups         = 128
	cloudflareMaxEntries        = 10000
	cloudflareMaxExpandSteps    = 250000
	cloudflareListName          = "aegis_blocklist"
	cloudflareListDescription   = "Managed by Aegis WAF"
	cloudflareRuleRef           = "aegis_blocklist"
	cloudflareRuleDescription   = "Aegis WAF blocklist"
	cloudflareRuleAction        = "block"
	cloudflareMaxRuleHostnames  = 128
	cloudflareAllowlistOnlyWarn = "Only addresses on the allowlist may enter the selected applications. Every other visitor is blocked by Aegis and at Cloudflare; check the allowlist before saving."
)

type cloudflareBlocklistSettings struct {
	BlockGroupIDs []int64
	AllowGroupIDs []int64
	AllowlistOnly bool
}

type cloudflareBlocklistInput struct {
	BlockGroupIDs []int64 `json:"block_group_ids"`
	AllowGroupIDs []int64 `json:"allow_group_ids"`
	AllowlistOnly bool    `json:"allowlist_only"`
	Revision      int64   `json:"revision"`
}

type cloudflareBlocklistPreview struct {
	AllowlistOnly bool     `json:"allowlist_only"`
	Entries       []string `json:"entries"`
	EntryCount    int      `json:"entry_count"`
	Added         []string `json:"added"`
	Removed       []string `json:"removed"`
	AddedCount    int      `json:"added_count"`
	RemovedCount  int      `json:"removed_count"`
	Warning       string   `json:"warning,omitempty"`
}

type cloudflareGroupChoice struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	ObjectCount int    `json:"object_count"`
}

type prefixWork struct {
	steps, limit int
}

func (w *prefixWork) tick() error {
	w.steps++
	if w.steps > w.limit {
		return refused("address selection is too large to expand safely", refusalProblem{Code: codeTooLarge, Field: "block_group_ids", Limit: maxLimit(cloudflareMaxExpandSteps, "steps"), Hint: "select smaller address groups for the Cloudflare blocklist"})
	}
	return nil
}

func cloudflareTooManyEntries() error {
	return refused("the Cloudflare blocklist allows at most 10000 entries", refusalProblem{Code: codeTooMany, Field: "block_group_ids", Received: cloudflareMaxEntries + 1, Limit: maxLimit(cloudflareMaxEntries, "entries"), Hint: "select address groups with fewer entries; Cloudflare's free plan allows 10000 list entries"})
}

func normalizeCloudflareGroupIDs(raw []int64, field string) ([]int64, error) {
	if len(raw) > cloudflareMaxGroups {
		return nil, refused("select at most 128 address groups", refusalProblem{Code: codeTooMany, Field: field, Received: len(raw), Limit: maxLimit(cloudflareMaxGroups, "groups"), Hint: "select at most 128 address groups"})
	}
	seen := make(map[int64]bool, len(raw))
	out := make([]int64, 0, len(raw))
	for n, id := range raw {
		if id < 1 {
			return nil, refused("select valid address group ids", refusalProblem{Code: codeInvalidValue, Field: field, Received: id, Hint: "select existing address group ids"})
		}
		if seen[id] {
			return nil, refused("select each address group once", refusalProblem{Code: codeDuplicate, Field: field + "[" + strconv.Itoa(n) + "]", Received: id, Hint: "remove the duplicate address group id"})
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func parseCloudflarePrefix(value string) (netip.Prefix, error) {
	if p, e := netip.ParsePrefix(value); e == nil {
		return p.Masked(), nil
	}
	ip, e := netip.ParseAddr(value)
	if e != nil || ip.Zone() != "" {
		return netip.Prefix{}, refused("address entry is not a valid IP address or CIDR", refusalProblem{Code: codeInvalidValue, Field: "value", Received: value, Hint: "use an IPv4 or IPv6 address or CIDR"})
	}
	ip = ip.Unmap()
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

func cloudflarePrefixEntry(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

func cloudflareEntryKey(value string) (string, error) {
	p, e := parseCloudflarePrefix(value)
	if e != nil {
		return "", e
	}
	return cloudflarePrefixEntry(p), nil
}

func splitCloudflarePrefix(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits() + 1
	addr := p.Masked().Addr()
	if addr.Is4() {
		a := addr.As4()
		index := bits - 1
		a[index/8] |= 1 << (7 - uint(index%8))
		return netip.PrefixFrom(addr, bits).Masked(), netip.PrefixFrom(netip.AddrFrom4(a), bits).Masked()
	}
	a := addr.As16()
	index := bits - 1
	a[index/8] |= 1 << (7 - uint(index%8))
	return netip.PrefixFrom(addr, bits).Masked(), netip.PrefixFrom(netip.AddrFrom16(a), bits).Masked()
}

func subtractSingleCloudflarePrefix(base, cut netip.Prefix) []netip.Prefix {
	if !base.Overlaps(cut) {
		return []netip.Prefix{base}
	}
	if cut.Bits() <= base.Bits() {
		return nil
	}
	out := []netip.Prefix{}
	for base.Bits() < cut.Bits() {
		left, right := splitCloudflarePrefix(base)
		if left.Overlaps(cut) {
			out = append(out, right)
			base = left
		} else {
			out = append(out, left)
			base = right
		}
	}
	return out
}

func subtractCloudflareBase(base netip.Prefix, cuts []netip.Prefix, work *prefixWork) ([]netip.Prefix, error) {
	parts := []netip.Prefix{base}
	for _, cut := range cuts {
		if e := work.tick(); e != nil {
			return nil, e
		}
		if !partOverlapsCloudflare(parts, cut) {
			continue
		}
		next := make([]netip.Prefix, 0, len(parts)+2)
		for _, part := range parts {
			next = append(next, subtractSingleCloudflarePrefix(part, cut)...)
			if len(next) > cloudflareMaxEntries {
				return nil, cloudflareTooManyEntries()
			}
		}
		parts = next
		if len(parts) == 0 {
			return nil, nil
		}
	}
	return parts, nil
}

func partOverlapsCloudflare(parts []netip.Prefix, cut netip.Prefix) bool {
	for _, part := range parts {
		if part.Overlaps(cut) {
			return true
		}
	}
	return false
}

func subtractCloudflareAllowed(blocked, allowed []netip.Prefix) ([]string, error) {
	work := &prefixWork{limit: cloudflareMaxExpandSteps}
	seen := map[string]bool{}
	for _, base := range blocked {
		remaining, e := subtractCloudflareBase(base, allowed, work)
		if e != nil {
			return nil, e
		}
		for _, part := range remaining {
			entry := cloudflarePrefixEntry(part)
			if !seen[entry] {
				seen[entry] = true
			}
		}
		if len(seen) > cloudflareMaxEntries {
			return nil, cloudflareTooManyEntries()
		}
	}
	out := make([]string, 0, len(seen))
	for entry := range seen {
		out = append(out, entry)
	}
	sort.Strings(out)
	return out, nil
}

func cloudflareSelectionPrefixes(catalog addressCatalog, sel addressSelection, field string) ([]netip.Prefix, error) {
	if len(sel.ObjectIDs) == 0 && len(sel.GroupIDs) == 0 {
		return nil, nil
	}
	values, e := catalog.expand(sel, field)
	if e != nil {
		return nil, e
	}
	if len(values) > cloudflareMaxEntries {
		return nil, cloudflareTooManyEntries()
	}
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

func cloudflarePrefixEntries(prefixes []netip.Prefix) []string {
	seen := map[string]bool{}
	for _, p := range prefixes {
		seen[cloudflarePrefixEntry(p)] = true
	}
	out := make([]string, 0, len(seen))
	for entry := range seen {
		out = append(out, entry)
	}
	sort.Strings(out)
	return out
}

// cloudflareBlocklistDesiredEntries expands the chosen address groups into the
// exact entries the shared list holds: blocked addresses without any allowlist
// address when blocking, or the allowlist itself when only allowlist addresses
// may enter.
func cloudflareBlocklistDesiredEntries(ctx context.Context, tx pgx.Tx, settings cloudflareBlocklistSettings) ([]string, error) {
	blocks, e := normalizeCloudflareGroupIDs(settings.BlockGroupIDs, "block_group_ids")
	if e != nil {
		return nil, e
	}
	allows, e := normalizeCloudflareGroupIDs(settings.AllowGroupIDs, "allow_group_ids")
	if e != nil {
		return nil, e
	}
	if settings.AllowlistOnly && len(allows) == 0 {
		return nil, refused("allowlist-only mode needs at least one allowlist group", refusalProblem{Code: codeMissingField, Field: "allow_group_ids", Hint: "select at least one allowlist group or turn off allowlist-only mode"})
	}
	catalog, e := loadAddressCatalog(ctx, tx)
	if e != nil {
		return nil, e
	}
	blocked, e := cloudflareSelectionPrefixes(catalog, addressSelection{GroupIDs: blocks}, "block_group_ids")
	if e != nil {
		return nil, e
	}
	allowed, e := cloudflareSelectionPrefixes(catalog, addressSelection{GroupIDs: allows}, "allow_group_ids")
	if e != nil {
		return nil, e
	}
	return cloudflareListEntries(cloudflarePrefixSelection{Blocked: blocked, Allowed: allowed, AllowlistOnly: settings.AllowlistOnly})
}

type cloudflarePrefixSelection struct {
	Blocked       []netip.Prefix
	Allowed       []netip.Prefix
	AllowlistOnly bool
}

func cloudflareListEntries(sel cloudflarePrefixSelection) ([]string, error) {
	if sel.AllowlistOnly {
		return cloudflarePrefixEntries(sel.Allowed), nil
	}
	return subtractCloudflareAllowed(sel.Blocked, sel.Allowed)
}

func readCloudflareAppliedEntries(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, e := tx.Query(ctx, "SELECT entry FROM cloudflare_blocklist_entries WHERE connection_id ORDER BY entry")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var entry string
		if e = rows.Scan(&entry); e != nil {
			return nil, e
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

func cloudflareEntryDiff(desired, applied []string) ([]string, []string) {
	want := make(map[string]bool, len(desired))
	have := make(map[string]bool, len(applied))
	for _, entry := range desired {
		want[entry] = true
	}
	for _, entry := range applied {
		have[entry] = true
	}
	added, removed := []string{}, []string{}
	for _, entry := range desired {
		if !have[entry] {
			added = append(added, entry)
		}
	}
	for _, entry := range applied {
		if !want[entry] {
			removed = append(removed, entry)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func cloudflareBlocklistSettingsFromInput(input cloudflareBlocklistInput) cloudflareBlocklistSettings {
	return cloudflareBlocklistSettings{BlockGroupIDs: input.BlockGroupIDs, AllowGroupIDs: input.AllowGroupIDs, AllowlistOnly: input.AllowlistOnly}
}

func (a *App) previewCloudflareBlocklist(w http.ResponseWriter, r *http.Request, _ identity) error {
	var input cloudflareBlocklistInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	ctx := r.Context()
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer rollbackCloudflareTx(ctx, tx)
	var exists bool
	if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM cloudflare_connections)").Scan(&exists); e != nil {
		return e
	}
	if !exists {
		return refusedAt(409, "connect Cloudflare before previewing the blocklist", refusalProblem{Code: codePrecondition, Field: "connection", Hint: "connect Cloudflare before previewing a blocklist"})
	}
	desired, e := cloudflareBlocklistDesiredEntries(ctx, tx, cloudflareBlocklistSettingsFromInput(input))
	if e != nil {
		return e
	}
	applied, e := readCloudflareAppliedEntries(ctx, tx)
	if e != nil {
		return e
	}
	added, removed := cloudflareEntryDiff(desired, applied)
	out := cloudflareBlocklistPreview{
		AllowlistOnly: input.AllowlistOnly,
		Entries:       desired,
		EntryCount:    len(desired),
		Added:         added,
		Removed:       removed,
		AddedCount:    len(added),
		RemovedCount:  len(removed),
	}
	if input.AllowlistOnly {
		out.Warning = cloudflareAllowlistOnlyWarn
	}
	respond(w, 200, out)
	return nil
}

func (a *App) saveCloudflareBlocklist(w http.ResponseWriter, r *http.Request, actor identity) error {
	var input cloudflareBlocklistInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	ctx := r.Context()
	if e := a.change(ctx, func(tx pgx.Tx) error { return a.writeCloudflareBlocklist(ctx, tx, input, actor) }); e != nil {
		return e
	}
	if syncErr := a.syncCloudflareBlocklist(ctx, actor.Username); syncErr != nil {
		slog.WarnContext(ctx, "Cloudflare blocklist saved locally but not synced; Aegis keeps blocking", "error", syncErr)
	}
	return a.respondCloudflareConnectionView(ctx, w)
}

func (a *App) writeCloudflareBlocklist(ctx context.Context, tx pgx.Tx, input cloudflareBlocklistInput, actor identity) error {
	blocks, e := normalizeCloudflareGroupIDs(input.BlockGroupIDs, "block_group_ids")
	if e != nil {
		return e
	}
	allows, e := normalizeCloudflareGroupIDs(input.AllowGroupIDs, "allow_group_ids")
	if e != nil {
		return e
	}
	var revision int64
	e = tx.QueryRow(ctx, "SELECT revision FROM cloudflare_connections WHERE id FOR UPDATE").Scan(&revision)
	if errors.Is(e, pgx.ErrNoRows) {
		return refusedAt(409, "connect Cloudflare before saving a blocklist", refusalProblem{Code: codePrecondition, Field: "connection", Hint: "connect Cloudflare before choosing a blocklist"})
	}
	if e != nil {
		return e
	}
	if revision != input.Revision {
		return apiError{409, "Cloudflare connection changed; reload before saving"}
	}
	if _, e = cloudflareBlocklistDesiredEntries(ctx, tx, cloudflareBlocklistSettings{BlockGroupIDs: blocks, AllowGroupIDs: allows, AllowlistOnly: input.AllowlistOnly}); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE cloudflare_connections SET block_group_ids=$1,allow_group_ids=$2,allowlist_only=$3,revision=revision+1,updated_at=now() WHERE id", blocks, allows, input.AllowlistOnly); e != nil {
		return e
	}
	return audit(ctx, tx, actor.Username, "cloudflare.blocklist.saved", "cloudflare")
}

func (a *App) respondCloudflareConnectionView(ctx context.Context, w http.ResponseWriter) error {
	current, e := a.readCloudflareConnection(ctx)
	if e != nil {
		return e
	}
	respond(w, 200, current.view)
	return nil
}

func (a *App) syncCloudflareBlocklistRoute(w http.ResponseWriter, r *http.Request, actor identity) error {
	if e := a.syncCloudflareBlocklist(r.Context(), actor.Username); e != nil {
		return e
	}
	return a.respondCloudflareConnectionView(r.Context(), w)
}

// validateCloudflareAddressGroups refuses an address group deletion while the
// Cloudflare blocklist still selects it, so a saved connection never points at
// a missing group, and refuses any address edit that would push the saved
// selection past the Cloudflare list limit, which would stop the snapshot from
// loading and every later configuration change from activating.
func validateCloudflareAddressGroups(ctx context.Context, tx pgx.Tx, catalog addressCatalog) error {
	var blocks, allows []int64
	var allowlistOnly bool
	e := tx.QueryRow(ctx, "SELECT block_group_ids,allow_group_ids,allowlist_only FROM cloudflare_connections WHERE id").Scan(&blocks, &allows, &allowlistOnly)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	for _, ids := range [][]int64{blocks, allows} {
		for _, id := range ids {
			if _, ok := catalog.groups[id]; !ok {
				return refusedAt(409, "address group is used by the Cloudflare blocklist; remove it from the blocklist first", refusalProblem{Code: codeConflict, Field: "id", Received: id, Hint: "remove the group from the Cloudflare blocklist before deleting it"})
			}
		}
	}
	return validateCloudflareBlocklistCapacity(catalog, cloudflareBlocklistSettings{BlockGroupIDs: blocks, AllowGroupIDs: allows, AllowlistOnly: allowlistOnly})
}

func validateCloudflareBlocklistCapacity(catalog addressCatalog, settings cloudflareBlocklistSettings) error {
	blocked, e := cloudflareSelectionPrefixes(catalog, addressSelection{GroupIDs: settings.BlockGroupIDs}, "block_group_ids")
	if e != nil {
		return cloudflareBlocklistAddressChangeRefusal(e)
	}
	allowed, e := cloudflareSelectionPrefixes(catalog, addressSelection{GroupIDs: settings.AllowGroupIDs}, "allow_group_ids")
	if e != nil {
		return cloudflareBlocklistAddressChangeRefusal(e)
	}
	if _, e = cloudflareListEntries(cloudflarePrefixSelection{Blocked: blocked, Allowed: allowed, AllowlistOnly: settings.AllowlistOnly}); e != nil {
		return cloudflareBlocklistAddressChangeRefusal(e)
	}
	return nil
}

func cloudflareBlocklistAddressChangeRefusal(e error) error {
	return refusedAt(409, "address change would invalidate the Cloudflare blocklist: "+e.Error(), refusalProblem{Code: codeConflict, Hint: "shrink the address group or remove it from the Cloudflare blocklist first"})
}

func (a *App) readCloudflareGroupChoices(ctx context.Context) ([]cloudflareGroupChoice, error) {
	rows, e := a.db.Query(ctx, "SELECT id,name,description,coalesce(cardinality(object_ids),0) FROM address_groups ORDER BY lower(name),id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []cloudflareGroupChoice{}
	for rows.Next() {
		var choice cloudflareGroupChoice
		if e = rows.Scan(&choice.ID, &choice.Name, &choice.Description, &choice.ObjectCount); e != nil {
			return nil, e
		}
		out = append(out, choice)
	}
	return out, rows.Err()
}
