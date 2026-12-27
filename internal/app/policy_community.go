package app

import (
	"context"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	community "github.com/nextgridit-team/Aegis-WAF/rules/community"
)

type policyCommunity struct {
	Enabled      bool         `json:"enabled"`
	Mode         string       `json:"mode"`
	UpdateMode   string       `json:"update_mode"`
	Selection    string       `json:"selection,omitempty"`
	Technologies []string     `json:"technologies,omitempty"`
	Rules        []policyRule `json:"rules"`
	// Deselected records the official rules a follow-mode operator keeps out
	// of the policy; the next sync re-applies them as deselected.
	Deselected []int64 `json:"deselected,omitempty"`
}
type policyCommunityInput struct {
	Enabled      bool     `json:"enabled"`
	Mode         string   `json:"mode"`
	UpdateMode   string   `json:"update_mode,omitempty"`
	Selection    string   `json:"selection,omitempty"`
	RuleIDs      []int64  `json:"rule_ids"`
	Technologies []string `json:"technologies,omitempty"`
	// Rules accepts the read view's expanded `rules` array verbatim so a
	// GET spec round-trips: rule_ids are derived from its rule_id entries
	// when rule_ids itself is not supplied. Entry contents beyond rule_id
	// are read-only echo; snapshots are re-resolved from the catalogue.
	Rules []policyRule `json:"rules,omitempty"`
}

func normalizeCommunityMode(mode string) (string, error) {
	if mode == "" {
		mode = "inherit" // Older policy revisions and API clients follow policy mode.
	}
	if mode != "inherit" && mode != "observe" && mode != "block" {
		return "", invalid("community mode must be inherit, observe or block")
	}
	return mode, nil
}

// Technologies name the protected application's stack. Guards scoped to a
// technology enforce only on policies that select it; omitted on update, the
// stored selection is preserved.
func normalizeCommunityTechnologies(values []string) ([]string, error) {
	if len(values) > 16 {
		return nil, invalid("at most 16 technologies per policy")
	}
	out := []string{}
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if len(value) < 1 || len(value) > 64 {
			return nil, invalid("technology labels must be 1-64 bytes")
		}
		if seen[value] {
			return nil, invalid("select each technology only once")
		}
		seen[value] = true
		out = append(out, value)
	}
	return out, nil
}

// Catalogue actions describe safe import defaults. Their policy-owned mode is
// explicit; native rules retain their saved action. Policy mode caps both.
func effectivePolicyRuleAction(s policySpec, rule policyRule) string {
	action := rule.Spec.Action
	if rule.Feed != nil {
		action = "block" // Follow policy, including legacy feed-derived groups.
		if s.Community != nil && s.Community.Mode == "observe" {
			action = "observe"
		}
		if !communityTechnologySelected(s.Community, rule.Feed) {
			action = "observe"
		}
	}
	if s.Mode == "observe" {
		return "observe"
	}
	return action
}

// A technology-scoped guard enforces only when the policy selects a matching
// technology; catalogue rules without a scoped technology enforce as before.
func communityTechnologySelected(c *policyCommunity, feed *policyFeedRule) bool {
	if feed == nil || !feed.TechnologyScoped || len(feed.Technology) == 0 {
		return true
	}
	if c == nil {
		return false
	}
	for _, technology := range c.Technologies {
		for _, scoped := range feed.Technology {
			if technology == scoped {
				return true
			}
		}
	}
	return false
}

// Stored groups retain snapshots even when disabled. Effective groups gate all
// feed-derived rules, including legacy catalogue selections with path scopes.
func storedPolicyGroups(s policySpec) []policyGroup {
	groups := append([]policyGroup{}, s.Groups...)
	if s.Community != nil {
		groups = append(groups, policyGroup{Name: "Community mitigations", Rules: s.Community.Rules})
	}
	return groups
}
func effectivePolicyGroups(s policySpec) []policyGroup {
	if s.Community == nil {
		return s.Groups
	}
	selected, existing := map[int64]bool{}, map[int64]bool{}
	if s.Community.Enabled {
		for _, r := range s.Community.Rules {
			selected[r.RuleID] = true
		}
	}
	groups := []policyGroup{}
	for _, group := range s.Groups {
		g := group
		g.Rules = []policyRule{}
		for _, r := range group.Rules {
			if r.Feed == nil || selected[r.RuleID] {
				g.Rules = append(g.Rules, r)
			}
			if r.Feed != nil {
				existing[r.RuleID] = true
			}
		}
		groups = append(groups, g)
	}
	extra := policyGroup{Name: "Community mitigations", Rules: []policyRule{}}
	if s.Community.Enabled {
		for _, r := range s.Community.Rules {
			if !existing[r.RuleID] {
				extra.Rules = append(extra.Rules, r)
			}
		}
	}
	return append(groups, extra)
}
func (a *App) normalizeCommunity(ctx context.Context, tx pgx.Tx, input *policyCommunityInput, frozen map[int64]policyRule) (*policyCommunity, error) {
	if input == nil {
		return nil, nil
	}
	if len(input.RuleIDs) == 0 {
		input.RuleIDs = viewRuleIDs(input.Rules)
	}
	if len(input.RuleIDs) > 100 {
		return nil, invalid("at most 100 community mitigations per policy")
	}
	technologies, e := normalizeCommunityTechnologies(input.Technologies)
	if e != nil {
		return nil, e
	}
	mode, e := normalizeCommunityMode(input.Mode)
	if e != nil {
		return nil, e
	}
	updateMode, e := normalizeCommunityUpdateMode(input.UpdateMode)
	if e != nil {
		return nil, e
	}
	selection, e := normalizeCommunitySelection(input.Selection)
	if e != nil {
		return nil, e
	}
	if updateMode != "follow" {
		selection = ""
	} else if selection == "" {
		selection = "recommended"
	}
	out := &policyCommunity{Enabled: input.Enabled, Mode: mode, UpdateMode: updateMode, Selection: selection, Technologies: technologies, Rules: []policyRule{}}
	seen := map[int64]bool{}
	for _, id := range input.RuleIDs {
		if id < 1 || seen[id] {
			return nil, invalid("select each community mitigation only once")
		}
		seen[id] = true
		rule, ok := frozen[id]
		if !ok {
			var e error
			rule, e = a.readPolicyLibraryRule(ctx, tx, id)
			if e != nil {
				return nil, e
			}
		}
		if rule.Feed == nil {
			return nil, invalid("community selections must reference catalogue rules")
		}
		out.Rules = append(out.Rules, rule)
	}
	if out.UpdateMode == "follow" {
		feed, e := loadOfficialFeedState(ctx, tx, out.Selection)
		if e != nil {
			return nil, e
		}
		if feed.FeedID != 0 {
			// A follow-mode operator may keep official rules out of the
			// policy; the deselection persists across syncs instead of being
			// silently resurrected.
			deselected := map[int64]bool{}
			for _, rule := range feed.Rules {
				deselected[rule.RuleID] = true
			}
			for _, id := range input.RuleIDs {
				delete(deselected, id)
			}
			out.Deselected = []int64{}
			for id := range deselected {
				out.Deselected = append(out.Deselected, id)
			}
			sort.Slice(out.Deselected, func(i, j int) bool { return out.Deselected[i] < out.Deselected[j] })
			out.Rules = followedCommunityRules(out.Rules, feed.FeedID, feed.Rules, deselected)
		}
	}
	if input.Enabled && len(out.Rules) == 0 {
		return nil, invalid("select at least one community mitigation")
	}
	return out, nil
}
func communitySelection(ctx context.Context, tx pgx.Tx) (*policyCommunity, error) {
	feed, e := loadOfficialFeedState(ctx, tx, "recommended")
	if e != nil {
		return nil, e
	}
	ids := make([]int64, 0, len(feed.Rules))
	for _, rule := range feed.Rules {
		ids = append(ids, rule.RuleID)
	}
	return (&App{}).normalizeCommunity(ctx, tx, &policyCommunityInput{Enabled: len(ids) > 0, RuleIDs: ids, UpdateMode: "follow", Selection: "recommended"}, nil)
}

// Bundle the shipped feed so the baseline is protected before the first network
// sync. Never reset a downloaded catalogue or recreate a deleted subscription.
func seedCommunityCatalogue(ctx context.Context, tx pgx.Tx) error {
	var id *int64
	var revision int
	e := tx.QueryRow(ctx, "SELECT b.feed_id,coalesce(f.manifest_revision,0) FROM built_in_rule_feeds b LEFT JOIN rule_feeds f ON f.id=b.feed_id WHERE b.key='aegis-community'").Scan(&id, &revision)
	if e != nil {
		return e
	}
	if id == nil || revision != 0 {
		return nil
	}
	raw, e := community.Files.ReadFile("release.json")
	if e != nil {
		return e
	}
	base, e := feedURL(communityFeedURL)
	if e != nil {
		return e
	}
	manifest, e := parseRuleManifest(raw, base)
	if e != nil {
		return e
	}
	raw, e = community.Files.ReadFile(manifest.Package.Path)
	if e != nil {
		return e
	}
	candidates, detections, e := parseCataloguePackage(ctx, manifest, raw)
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "SELECT version FROM config_version WHERE id FOR UPDATE"); e != nil {
		return e
	}
	// The bundled baseline ships inside the image and is build-bounded; it is
	// the initial state, not network-driven growth, so it seeds without the
	// growth caps. Every later network sync enforces them.
	return commitCatalogue(ctx, tx, catalogueCommit{ID: *id, Manifest: manifest, Items: candidates, Detections: detections})
}
