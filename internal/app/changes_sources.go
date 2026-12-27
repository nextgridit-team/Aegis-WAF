package app

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// The two change-feed sources: the audit trail and the alert inbox. Each query
// reads its source forward from the cursor id, oldest first, asking for one
// row more than the page so "more" is exact. A row the caller may not see
// still moves the cursor past itself, so a hidden row is never scanned twice
// and never returned later. The returned watermark only passes rows whose at
// is settled; anything newer stays above it and is returned again by the next
// call, so a row whose transaction commits out of id order is never skipped.

// changesAudit reads the next audit entries. Session, read and tool-call rows
// describe how a caller used the gateway rather than what changed, so they are
// left out before they count against the page.
func (a *App) changesAudit(ctx context.Context, after int64, limit int, settled time.Time) ([]changeEntry, int64, bool, error) {
	rows, e := a.db.Query(ctx, "SELECT id,at,actor,action,resource FROM audit_events WHERE id>$1 AND action<>ALL($2) ORDER BY id LIMIT $3", after, changesAuditNoiseActions(), limit+1)
	if e != nil {
		return nil, after, false, e
	}
	defer rows.Close()
	out := []changeEntry{}
	last, scanned, waiting := after, 0, false
	for rows.Next() {
		var entry changeEntry
		if e = rows.Scan(&entry.ID, &entry.At, &entry.Actor, &entry.Action, &entry.Resource); e != nil {
			return nil, after, false, e
		}
		scanned++
		if scanned > limit {
			continue
		}
		if !waiting {
			if entry.At.After(settled) {
				waiting = true
			} else {
				last = entry.ID
			}
		}
		kind, ok := changesAuditType(entry.Action)
		if !ok {
			continue
		}
		entry.source = changesSourceAudit
		entry.Type = kind
		entry.Resource = truncateChangeText(entry.Resource, changesResourceMax)
		out = append(out, entry)
	}
	if e = rows.Err(); e != nil {
		return nil, after, false, e
	}
	return out, last, scanned > limit, nil
}

// changesAlerts reads new inbox alerts as incidents.
func (a *App) changesAlerts(ctx context.Context, after int64, limit int, settled time.Time) ([]changeEntry, int64, bool, error) {
	rows, e := a.db.Query(ctx, "SELECT id,at,data FROM alerts WHERE id>$1 ORDER BY id LIMIT $2", after, limit+1)
	if e != nil {
		return nil, after, false, e
	}
	defer rows.Close()
	out := []changeEntry{}
	last, scanned, waiting := after, 0, false
	for rows.Next() {
		var id int64
		var at time.Time
		var raw []byte
		if e = rows.Scan(&id, &at, &raw); e != nil {
			return nil, after, false, e
		}
		scanned++
		if scanned > limit {
			continue
		}
		if !waiting {
			if at.After(settled) {
				waiting = true
			} else {
				last = id
			}
		}
		var data struct {
			Kind   string `json:"kind"`
			SiteID int64  `json:"site_id"`
			Title  string `json:"title"`
			Count  int64  `json:"count"`
		}
		if e = json.Unmarshal(raw, &data); e != nil {
			return nil, after, false, e
		}
		out = append(out, changeEntry{
			Type:   changesTypeIncident,
			At:     at,
			ID:     id,
			Kind:   data.Kind,
			Title:  truncateChangeText(data.Title, changesTitleMax),
			Count:  data.Count,
			SiteID: data.SiteID,
			source: changesSourceAlert,
		})
	}
	if e = rows.Err(); e != nil {
		return nil, after, false, e
	}
	return out, last, scanned > limit, nil
}

// changeIDRef is one entry's reference to the object id its resource holds.
type changeIDRef struct {
	index int
	id    int64
}

// changesLookupPrefixes are the audit action prefixes whose resource holds an
// object id that resolves to the applications the object belongs to.
var changesLookupPrefixes = []string{"rule.", "policy.", "feed."}

// changesAttributeSites fills each audit entry's application where the action
// and resource name one. Actions whose resource is the application id read it
// directly; rule, policy and feed entries resolve the resource id to the
// applications it belongs to. Anything else - a workspace-wide object, a
// policy assigned to several applications, a deleted rule - stays
// unattributed (site 0) and is therefore left out for an application-scoped
// caller.
func (a *App) changesAttributeSites(ctx context.Context, entries []changeEntry) error {
	refs := changesSiteRefs(entries)
	steps := []struct {
		prefix  string
		resolve func(context.Context, []changeIDRef) ([]int64, error)
	}{
		{"rule.", a.changesRuleSites},
		{"policy.", a.changesPolicySites},
		{"feed.", a.changesFeedSites},
	}
	for _, step := range steps {
		list := refs[step.prefix]
		if len(list) == 0 {
			continue
		}
		sites, e := step.resolve(ctx, list)
		if e != nil {
			return e
		}
		for n := range list {
			entries[list[n].index].SiteID = sites[n]
		}
	}
	return nil
}

// changesSiteRefs sets the directly named application on each entry that
// carries one and collects the object-id references grouped by action
// prefix for the lookup steps.
func changesSiteRefs(entries []changeEntry) map[string][]changeIDRef {
	refs := map[string][]changeIDRef{}
	for n := range entries {
		entry := &entries[n]
		if entry.source != changesSourceAudit {
			continue
		}
		if changesSiteActions[entry.Action] {
			entry.SiteID = changesResourceSiteID(entry.Resource)
			continue
		}
		for _, prefix := range changesLookupPrefixes {
			if !strings.HasPrefix(entry.Action, prefix) {
				continue
			}
			if id := changesResourceID(entry.Resource); id > 0 {
				refs[prefix] = append(refs[prefix], changeIDRef{n, id})
			}
			break
		}
	}
	return refs
}

// changesRefIDs collects the distinct object ids of one reference list.
func changesRefIDs(refs []changeIDRef) []int64 {
	ids := make([]int64, 0, len(refs))
	seen := map[int64]bool{}
	for _, ref := range refs {
		if !seen[ref.id] {
			seen[ref.id] = true
			ids = append(ids, ref.id)
		}
	}
	return ids
}

// changesRuleSites resolves rule ids to their application, in the order of
// refs; a deleted rule resolves to 0.
func (a *App) changesRuleSites(ctx context.Context, refs []changeIDRef) ([]int64, error) {
	rows, e := a.db.Query(ctx, "SELECT id,site_id FROM rules WHERE id=ANY($1)", changesRefIDs(refs))
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	found := map[int64]int64{}
	for rows.Next() {
		var id, site int64
		if e = rows.Scan(&id, &site); e != nil {
			return nil, e
		}
		found[id] = site
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	return changesRefLookup(refs, found), nil
}

// changesPolicySites resolves policy ids to the one application they are
// assigned to. A policy assigned to several applications, or to none, is not
// attributed so a scoped caller cannot see a change touching other
// applications through it.
func (a *App) changesPolicySites(ctx context.Context, refs []changeIDRef) ([]int64, error) {
	rows, e := a.db.Query(ctx, "SELECT policy_id,site_id FROM policy_assignments WHERE policy_id=ANY($1)", changesRefIDs(refs))
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	assigned := map[int64][]int64{}
	for rows.Next() {
		var policy, site int64
		if e = rows.Scan(&policy, &site); e != nil {
			return nil, e
		}
		assigned[policy] = append(assigned[policy], site)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	found := map[int64]int64{}
	for policy, sites := range assigned {
		if len(sites) == 1 {
			found[policy] = sites[0]
		}
	}
	return changesRefLookup(refs, found), nil
}

// changesFeedSites resolves feed ids to their application; a workspace-wide
// feed has none and resolves to 0.
func (a *App) changesFeedSites(ctx context.Context, refs []changeIDRef) ([]int64, error) {
	rows, e := a.db.Query(ctx, "SELECT id,coalesce(site_id,0) FROM rule_feeds WHERE id=ANY($1)", changesRefIDs(refs))
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	found := map[int64]int64{}
	for rows.Next() {
		var id, site int64
		if e = rows.Scan(&id, &site); e != nil {
			return nil, e
		}
		found[id] = site
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	return changesRefLookup(refs, found), nil
}

// changesRefLookup returns the resolved application of each ref, in order.
func changesRefLookup(refs []changeIDRef, found map[int64]int64) []int64 {
	sites := make([]int64, len(refs))
	for n, ref := range refs {
		sites[n] = found[ref.id]
	}
	return sites
}
