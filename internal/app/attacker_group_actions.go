package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Attacker-view group actions (#1432): one operator action on an explicit
// list of addresses from one attacker-view group, with an end time. The
// three actions reuse existing enforcement: block rides the temporary-block
// overlay path, slow down uses the per-client flood limiter with the
// tighten-only browsing floor, and check the browser uses the existing
// bot-challenge and clearance flow.

const (
	attackerGroupActionSlow      = "slow"
	attackerGroupActionChallenge = "challenge"
	attackerGroupActionBlock     = "block"

	attackerGroupDefaultTTLSeconds = 3600
	attackerGroupMinTTLSeconds     = 60
	attackerGroupMaxTTLSeconds     = 86400
	attackerGroupMaxAddresses      = 16
	attackerGroupMaxSites          = 100
	attackerGroupMaxReason         = 500
	attackerGroupMaxSummary        = 500
	attackerGroupMaxSigns          = 8
	attackerGroupAddressTextMax    = 64
	attackerGroupReadTimeout       = 5 * time.Second
	attackerGroupPreviewRowLimit   = 50000
	attackerGroupActivePerSite     = maxActiveTemporaryBlocks

	// attackerGroupSlowRate and attackerGroupSlowBurst are the tighten-only
	// browsing floor: the smallest budget that still lets a visitor browse.
	attackerGroupSlowRate  = tightenFloorClientRate
	attackerGroupSlowBurst = tightenFloorClientBurst
)

// attackerGroupActionInput is the POST /api/attacker-group-actions payload and
// the shared preview input (preview reads action, addresses, site_ids and
// minutes only).
type attackerGroupActionInput struct {
	Action     string   `json:"action"`
	Addresses  []string `json:"addresses"`
	SiteIDs    []int64  `json:"site_ids"`
	TTLSeconds int      `json:"ttl_seconds,omitempty"`
	Reason     string   `json:"reason,omitempty"`
	Signs      []string `json:"signs,omitempty"`
	Confidence string   `json:"confidence,omitempty"`
	Why        string   `json:"why,omitempty"`
	Minutes    int      `json:"minutes,omitempty"`
}

// attackerGroupPreviewInput is the preview body; it shares the action shape
// so a preview can be replayed against the create input.
type attackerGroupPreviewInput struct {
	Action    string   `json:"action"`
	Addresses []string `json:"addresses"`
	SiteIDs   []int64  `json:"site_ids"`
	Minutes   int      `json:"minutes,omitempty"`
}

// attackerGroupSummary keeps the group description recorded on the action.
type attackerGroupSummary struct {
	Signs      []string `json:"signs,omitempty"`
	Confidence string   `json:"confidence,omitempty"`
	Why        string   `json:"why,omitempty"`
}

// attackerGroupPreviewAddress is one candidate address in the preview.
type attackerGroupPreviewAddress struct {
	Address    string `json:"address"`
	Selected   bool   `json:"selected"`
	NormalUse  bool   `json:"normal_use"`
	SignedIn   bool   `json:"signed_in"`
	Requests   int64  `json:"requests"`
	GotThrough int64  `json:"got_through"`
	Blocked    int64  `json:"blocked"`
}

// attackerGroupLeftOut names one address the action can never include and why.
type attackerGroupLeftOut struct {
	Address    string `json:"address"`
	Reason     string `json:"reason"`
	ReasonText string `json:"reason_text"`
}

// attackerGroupPreview is the POST /api/attacker-group-actions/preview body.
type attackerGroupPreview struct {
	Action            string                        `json:"action"`
	Minutes           int                           `json:"minutes"`
	AddressLimit      int                           `json:"address_limit"`
	DefaultTTLSeconds int                           `json:"default_ttl_seconds"`
	MaxTTLSeconds     int                           `json:"max_ttl_seconds"`
	Addresses         []attackerGroupPreviewAddress `json:"addresses"`
	SelectedCount     int                           `json:"selected_count"`
	NormalUseCount    int                           `json:"normal_use_count"`
	SignedInCount     int                           `json:"signed_in_count"`
	LeftOut           []attackerGroupLeftOut        `json:"left_out"`
	Applications      []attackerApp                 `json:"applications"`
	LimitExceeded     bool                          `json:"limit_exceeded"`
}

// attackerGroupActionView is the management read shape of one action.
type attackerGroupActionView struct {
	ID               int64                `json:"id"`
	Action           string               `json:"action"`
	Reason           string               `json:"reason"`
	CreatedBy        string               `json:"created_by"`
	CreatedAt        time.Time            `json:"created_at"`
	ExpiresAt        time.Time            `json:"expires_at"`
	ExtendedAt       *time.Time           `json:"extended_at,omitempty"`
	ExtendedBy       string               `json:"extended_by,omitempty"`
	EndedAt          *time.Time           `json:"ended_at,omitempty"`
	EndedBy          string               `json:"ended_by,omitempty"`
	Status           string               `json:"status"`
	RemainingSeconds int64                `json:"remaining_seconds"`
	Addresses        []string             `json:"addresses"`
	RemovedAddresses []string             `json:"removed_addresses,omitempty"`
	Sites            []attackerApp        `json:"sites"`
	AddressCount     int                  `json:"address_count"`
	Group            attackerGroupSummary `json:"group"`
}

// normalizeAttackerGroupAction checks the action name.
func normalizeAttackerGroupAction(action string) (string, error) {
	switch action {
	case attackerGroupActionSlow, attackerGroupActionChallenge, attackerGroupActionBlock:
		return action, nil
	}
	return "", refused("action must be slow, challenge or block", refusalProblem{Code: codeInvalidValue, Field: "action", Received: action, Allowed: []string{attackerGroupActionSlow, attackerGroupActionChallenge, attackerGroupActionBlock}, Hint: "set action to slow, challenge or block"})
}

// normalizeAttackerGroupTTL validates the action lifetime: 1 hour is the
// default when zero, 24 hours is the maximum.
func normalizeAttackerGroupTTL(ttl int) (int, error) {
	if ttl == 0 {
		return attackerGroupDefaultTTLSeconds, nil
	}
	if ttl < attackerGroupMinTTLSeconds || ttl > attackerGroupMaxTTLSeconds {
		return 0, refused(fmt.Sprintf("ttl_seconds must be between %d and %d", attackerGroupMinTTLSeconds, attackerGroupMaxTTLSeconds), refusalProblem{Code: codeOutOfRange, Field: "ttl_seconds", Received: ttl, Limit: rangeLimit(attackerGroupMinTTLSeconds, attackerGroupMaxTTLSeconds), Hint: "use ttl_seconds between 60 and 86400; 3600 (1 hour) is the default"})
	}
	return ttl, nil
}

// normalizeAttackerGroupAddresses parses single addresses (never ranges),
// deduplicates them in input order and enforces the per-action cap.
func normalizeAttackerGroupAddresses(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, refused("provide at least one address", refusalProblem{Code: codeMissingField, Field: "addresses", Hint: "select at least one address from the group preview"})
	}
	if len(raw) > attackerGroupMaxAddresses {
		return nil, refused(fmt.Sprintf("at most %d addresses may be named in one group action", attackerGroupMaxAddresses), refusalProblem{Code: codeTooMany, Field: "addresses", Received: len(raw), Limit: maxLimit(attackerGroupMaxAddresses, "addresses"), Hint: fmt.Sprintf("select at most %d addresses, the same bound as one temporary block's source list", attackerGroupMaxAddresses)})
	}
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for n, value := range raw {
		text, e := normalizeAttackerGroupAddress(value, n)
		if e != nil {
			return nil, e
		}
		if !seen[text] {
			seen[text] = true
			out = append(out, text)
		}
	}
	return out, nil
}

// normalizeAttackerGroupAddress parses one single address without a zone.
func normalizeAttackerGroupAddress(value string, n int) (string, error) {
	text := strings.TrimSpace(value)
	field := fmt.Sprintf("addresses[%d]", n)
	if strings.Contains(text, "/") {
		return "", refused("provide single addresses, not CIDR ranges", refusalProblem{Code: codeInvalidValue, Field: field, Received: text, Hint: "use the addresses shown in the group preview"})
	}
	addr, e := netip.ParseAddr(text)
	if e != nil || addr.Zone() != "" {
		return "", refused("invalid address", refusalProblem{Code: codeInvalidValue, Field: field, Received: text, Limit: maxLimit(attackerGroupAddressTextMax, "bytes"), Hint: "use an IPv4 or IPv6 address without a zone"})
	}
	return addr.Unmap().String(), nil
}

// normalizeAttackerGroupSites validates the target applications.
func normalizeAttackerGroupSites(raw []int64) ([]int64, error) {
	if len(raw) == 0 {
		return nil, refused("provide at least one application in site_ids", refusalProblem{Code: codeMissingField, Field: "site_ids", Hint: "take the applications from the attacker-view group"})
	}
	if len(raw) > attackerGroupMaxSites {
		return nil, refused(fmt.Sprintf("at most %d applications may be named in one group action", attackerGroupMaxSites), refusalProblem{Code: codeTooMany, Field: "site_ids", Received: len(raw), Limit: maxLimit(attackerGroupMaxSites, "applications"), Hint: "name at most 100 applications"})
	}
	out := make([]int64, 0, len(raw))
	seen := map[int64]bool{}
	for n, id := range raw {
		if id < 1 {
			return nil, refused("site_ids entries must be positive application ids", refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("site_ids[%d]", n), Received: id, Limit: rangeLimit(1, 1<<31-1), Hint: "use application ids from the group preview"})
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

// normalizeAttackerGroupReason validates the required reason.
func normalizeAttackerGroupReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > attackerGroupMaxReason || containsNUL(reason) || !utf8.ValidString(reason) {
		return "", refused(fmt.Sprintf("provide a reason of 1–%d readable bytes", attackerGroupMaxReason), refusalProblem{Code: codeInvalidValue, Field: "reason", Limit: maxLimit(attackerGroupMaxReason, "bytes"), Hint: fmt.Sprintf("give a readable reason of 1–%d bytes", attackerGroupMaxReason)})
	}
	return reason, nil
}

// normalizeAttackerGroupSummary validates the optional group description
// recorded with the action and used to offer addresses that join later.
func normalizeAttackerGroupSummary(in attackerGroupActionInput) (attackerGroupSummary, []byte, error) {
	summary := attackerGroupSummary{Signs: normalizeAttackerGroupSigns(in.Signs), Confidence: strings.TrimSpace(in.Confidence), Why: strings.TrimSpace(in.Why)}
	if e := validateAttackerGroupSummary(summary); e != nil {
		return summary, nil, e
	}
	raw, e := json.Marshal(summary)
	if e != nil {
		return summary, nil, e
	}
	return summary, raw, nil
}

// normalizeAttackerGroupSigns keeps up to eight distinct bounded sign names.
func normalizeAttackerGroupSigns(raw []string) []string {
	signs := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, value := range raw {
		text := truncateChangeText(strings.TrimSpace(value), 32)
		if text == "" || seen[text] || len(signs) >= attackerGroupMaxSigns {
			continue
		}
		seen[text] = true
		signs = append(signs, text)
	}
	return signs
}

// validateAttackerGroupSummary bounds the recorded confidence and why text.
func validateAttackerGroupSummary(summary attackerGroupSummary) error {
	if len(summary.Confidence) <= 16 && len(summary.Why) <= attackerGroupMaxSummary && !containsNUL(summary.Why) && !containsNUL(summary.Confidence) && utf8.ValidString(summary.Why) && utf8.ValidString(summary.Confidence) {
		return nil
	}
	return refused("group description is too long or unreadable", refusalProblem{Code: codeInvalidValue, Field: "why", Limit: maxLimit(attackerGroupMaxSummary, "bytes"), Hint: "keep the group description to 500 readable bytes"})
}

// attackerGroupPreviewAPI registers the preview route.
func attackerGroupPreviewAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("POST /api/attacker-group-actions/preview", a.wrap(true, a.previewAttackerGroupAction))
}

func init() { registerRoutes(attackerGroupPreviewAPI) }

// previewAttackerGroupAction serves POST /api/attacker-group-actions/preview.
func (a *App) previewAttackerGroupAction(w http.ResponseWriter, r *http.Request, who identity) error {
	var in attackerGroupPreviewInput
	if e := decode(w, r, &in); e != nil {
		return e
	}
	action, e := normalizeAttackerGroupAction(in.Action)
	if e != nil {
		return e
	}
	sites, e := normalizeAttackerGroupSites(in.SiteIDs)
	if e != nil {
		return e
	}
	if who.ApplicationScope != nil && !scopeCovers(who.ApplicationScope, sites) {
		return apiError{403, "application is outside this caller's application scope"}
	}
	addresses, e := normalizeAttackerGroupPreviewAddresses(in.Addresses)
	if e != nil {
		return e
	}
	minutes := in.Minutes
	if minutes == 0 {
		minutes = attackerDefaultMinutes
	}
	if !attackerMinutesAllowed(minutes) {
		return invalid("minutes must be 1, 5, 15, 30 or 60")
	}
	ctx, cancel := context.WithTimeout(r.Context(), attackerGroupReadTimeout)
	defer cancel()
	result, e := a.attackerGroupPreviewFor(ctx, attackerGroupPreviewRequest{action: action, addresses: addresses, sites: sites, minutes: minutes})
	if e != nil {
		return e
	}
	respond(w, 200, result)
	return nil
}

// normalizeAttackerGroupPreviewAddresses accepts the addresses the view
// displayed (up to one address list) and canonicalizes them.
func normalizeAttackerGroupPreviewAddresses(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, refused("provide at least one address", refusalProblem{Code: codeMissingField, Field: "addresses", Hint: "select the addresses shown in the group"})
	}
	if len(raw) > attackerAddressListLimit {
		return nil, refused(fmt.Sprintf("at most %d addresses may be previewed at once", attackerAddressListLimit), refusalProblem{Code: codeTooMany, Field: "addresses", Received: len(raw), Limit: maxLimit(attackerAddressListLimit, "addresses"), Hint: "preview the addresses the view displays"})
	}
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for n, value := range raw {
		text, e := normalizeAttackerGroupAddress(value, n)
		if e != nil {
			return nil, e
		}
		if !seen[text] {
			seen[text] = true
			out = append(out, text)
		}
	}
	return out, nil
}

// attackerGroupPreviewRequest is one validated preview read.
type attackerGroupPreviewRequest struct {
	action    string
	addresses []string
	sites     []int64
	minutes   int
}

// attackerGroupPreviewFor reads the recent traffic and exclusion sets for one
// preview inside a bounded read-only transaction.
func (a *App) attackerGroupPreviewFor(ctx context.Context, request attackerGroupPreviewRequest) (attackerGroupPreview, error) {
	tx, e := a.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return attackerGroupPreview{}, e
	}
	defer rollbackTx(ctx, tx, "attacker group preview")
	preview, e := attackerGroupPreviewTx(ctx, tx, request)
	if e != nil {
		return attackerGroupPreview{}, e
	}
	if e = tx.Commit(ctx); e != nil {
		return attackerGroupPreview{}, e
	}
	return preview, nil
}

// attackerGroupPreviewTx computes one preview against the transaction's
// stored access rows and the application exclusion sets.
func attackerGroupPreviewTx(ctx context.Context, tx pgx.Tx, request attackerGroupPreviewRequest) (attackerGroupPreview, error) {
	configs, owner, e := attackerGroupExclusionSets(ctx, tx)
	if e != nil {
		return attackerGroupPreview{}, e
	}
	stats, e := loadAttackerGroupAddressStats(ctx, tx, request.addresses, request.sites, request.minutes)
	if e != nil {
		return attackerGroupPreview{}, e
	}
	apps, e := loadAttackerGroupApplications(ctx, tx, request.sites)
	if e != nil {
		return attackerGroupPreview{}, e
	}
	out := attackerGroupPreview{Action: request.action, Minutes: request.minutes, AddressLimit: attackerGroupMaxAddresses, DefaultTTLSeconds: attackerGroupDefaultTTLSeconds, MaxTTLSeconds: attackerGroupMaxTTLSeconds, Addresses: []attackerGroupPreviewAddress{}, LeftOut: []attackerGroupLeftOut{}, Applications: apps}
	for _, address := range request.addresses {
		addr, e := netip.ParseAddr(address)
		if e != nil {
			addr = netip.Addr{}
		}
		if reason := attackerGroupLeftOutReason(addr, request.sites, configs, owner); reason != "" {
			out.LeftOut = append(out.LeftOut, attackerGroupLeftOut{Address: address, Reason: reason, ReasonText: attackerGroupLeftOutText(reason)})
			continue
		}
		out.addPreviewAddress(address, stats[address])
	}
	out.LimitExceeded = len(out.Addresses) > attackerGroupMaxAddresses
	return out, nil
}

// addPreviewAddress appends one eligible preview row and its default selection.
func (p *attackerGroupPreview) addPreviewAddress(address string, stat attackerGroupAddressStat) {
	item := attackerGroupPreviewAddress{Address: address, Requests: stat.requests, GotThrough: stat.gotThrough, Blocked: stat.blocked, SignedIn: stat.signedIn, NormalUse: stat.gotThrough > 0 || stat.signedIn}
	item.Selected = !item.NormalUse
	if item.NormalUse {
		p.NormalUseCount++
	}
	if item.SignedIn {
		p.SignedInCount++
	}
	if item.Selected {
		p.SelectedCount++
	}
	p.Addresses = append(p.Addresses, item)
}
