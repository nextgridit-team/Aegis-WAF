package app

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// The one action the private-address refusal notice offers (issue #1396):
// add the refused local network to the allow entries of the policies that
// decide it for the application, in one transaction, after the operator has
// confirmed it in the dashboard and seen what allow entries do in that policy.
// Nothing is allowed without this explicit request: the body names the exact
// policies and revisions the offer was computed from, a stale revision is
// refused, and only a local network (private, loopback or link-local) is
// accepted here.
const maxPrivateNetworkAllowPolicies = 8

// privateNetworkAllowReference names one policy and the revision the offer
// was computed from.
type privateNetworkAllowReference struct {
	ID       int64 `json:"id"`
	Revision int64 `json:"revision"`
}

// privateNetworkAllowInput is the body of POST /api/policies/allow-private-network.
type privateNetworkAllowInput struct {
	SiteID   int64                          `json:"site_id"`
	Network  string                         `json:"network"`
	Policies []privateNetworkAllowReference `json:"policies"`
}

// privateNetworkAllowAPI registers the allow-network action of the dashboard
// notice.
func privateNetworkAllowAPI(a *App, m *http.ServeMux) {
	m.HandleFunc(privateCountryAllowRoute, a.wrap(true, a.allowPrivateNetwork))
}

func init() {
	registerRoutes(privateNetworkAllowAPI)
	adminScopeHooks[privateCountryAllowRoute] = privateNetworkAllowScopeHook
}

// privateNetworkAllowScopeHook resolves the application named in the request
// body, so a scoped administrator may only allow networks for its own
// applications.
func privateNetworkAllowScopeHook(_ context.Context, _ *App, r *http.Request, who identity) bool {
	var input privateNetworkAllowInput
	if !scopeDecodeBody(r, &input) || input.SiteID < 1 {
		return false
	}
	return scopeCovers(who.ApplicationScope, []int64{input.SiteID})
}

// allowPrivateNetwork is the handler of POST /api/policies/allow-private-network.
func (a *App) allowPrivateNetwork(w http.ResponseWriter, r *http.Request, i identity) error {
	var input privateNetworkAllowInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	if e := validatePrivateNetworkAllowInput(input); e != nil {
		return e
	}
	network, e := privateNetworkPrefix(input.Network)
	if e != nil {
		return e
	}
	ctx := r.Context()
	saved := make([]map[string]any, 0, len(input.Policies))
	target := privateNetworkAllowTarget{siteID: input.SiteID, network: network}
	e = a.change(ctx, func(tx pgx.Tx) error {
		if e := requireSiteExists(ctx, tx, input.SiteID); e != nil {
			return e
		}
		for _, ref := range input.Policies {
			revision, changed, e := a.allowNetworkOnPolicy(ctx, tx, target, ref, i)
			if e != nil {
				return e
			}
			saved = append(saved, map[string]any{"id": ref.ID, "revision": revision, "changed": changed})
		}
		return audit(ctx, tx, i.Username, privateCountryAuditAction, privateNetworkAuditResource(input.SiteID, network, input.Policies))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"network": network, "policies": saved})
	return nil
}

// validatePrivateNetworkAllowInput checks the request shape before any
// database work: one application, one to eight policies, each once.
func validatePrivateNetworkAllowInput(input privateNetworkAllowInput) error {
	problems := []refusalProblem{}
	if input.SiteID < 1 {
		problems = append(problems, refusalProblem{Code: codeMissingField, Field: "site_id", Received: input.SiteID, Hint: "name the application the notice is for"})
	}
	if len(input.Policies) == 0 || len(input.Policies) > maxPrivateNetworkAllowPolicies {
		problems = append(problems, refusalProblem{Code: codeInvalidValue, Field: "policies", Received: len(input.Policies), Limit: rangeLimit(1, maxPrivateNetworkAllowPolicies), Hint: "list the policies and revisions the notice named"})
	}
	seen := map[int64]bool{}
	for n, ref := range input.Policies {
		if ref.ID < 1 {
			problems = append(problems, refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("policies[%d].id", n), Received: ref.ID, Hint: "name an existing policy id"})
		} else if seen[ref.ID] {
			problems = append(problems, refusalProblem{Code: codeDuplicate, Field: fmt.Sprintf("policies[%d].id", n), Received: ref.ID, Hint: "name each policy once"})
		}
		if ref.Revision < 1 {
			problems = append(problems, refusalProblem{Code: codeInvalidValue, Field: fmt.Sprintf("policies[%d].revision", n), Received: ref.Revision, Hint: "send the policy revision the offer was computed from"})
		}
		seen[ref.ID] = true
	}
	if len(problems) > 0 {
		return refused("invalid allow-network request", problems...)
	}
	return nil
}

// requireSiteExists refuses a site id that names no application.
func requireSiteExists(ctx context.Context, tx pgx.Tx, siteID int64) error {
	var exists bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sites WHERE id=$1)", siteID).Scan(&exists); e != nil {
		return e
	}
	if !exists {
		return refusedAt(404, "application not found", refusalProblem{Code: codeNotFound, Field: "site_id", Received: siteID, Hint: "list applications to find a current application id"})
	}
	return nil
}

// privateNetworkAllowTarget is the application and local network one
// allow-network action adds.
type privateNetworkAllowTarget struct {
	siteID  int64
	network string
}

// allowNetworkOnPolicy adds the network to one policy's CIDR allow list
// through the ordinary policy save code path. A policy that already covers
// the network is left unchanged; its stored revision is returned.
func (a *App) allowNetworkOnPolicy(ctx context.Context, tx pgx.Tx, target privateNetworkAllowTarget, ref privateNetworkAllowReference, i identity) (int64, bool, error) {
	base, applications, e := loadPolicyEditBase(ctx, tx, ref.ID, ref.Revision)
	if e != nil {
		return 0, false, e
	}
	if !assignmentsNameSite(applications, target.siteID) {
		return 0, false, refusedAt(409, "policy is not assigned to this application", refusalProblem{Code: codeConflict, Field: "policies", Received: ref.ID, Hint: "use the policies the notice named for the application"})
	}
	added, e := appendPrivateNetworkAllow(&base, target.network)
	if e != nil {
		return 0, false, e
	}
	if !added {
		return ref.Revision, false, nil
	}
	result, e := a.savePolicyTx(ctx, tx, ref.ID, policyInput{Spec: base, Applications: applications, Revision: ref.Revision}, i)
	if e != nil {
		return 0, false, e
	}
	return result.Revision, true, nil
}

// assignmentsNameSite reports whether one policy's assignments name the site.
func assignmentsNameSite(assignments []policyAssignment, siteID int64) bool {
	for _, assignment := range assignments {
		if assignment.SiteID == siteID {
			return true
		}
	}
	return false
}

// appendPrivateNetworkAllow appends the network to the policy's CIDR allow
// list unless an existing entry already contains it. It reports whether the
// list changed.
func appendPrivateNetworkAllow(input *policySpecInput, network string) (bool, error) {
	wanted, e := netip.ParsePrefix(network)
	if e != nil {
		return false, refused("provide a local network address or CIDR", refusalProblem{Code: codeInvalidValue, Field: "network", Received: network, Hint: "use an address or CIDR inside a private, loopback or link-local range"})
	}
	wanted = wanted.Masked()
	for _, value := range input.NetworkAccess.AllowCIDRs {
		prefix, e := netip.ParsePrefix(strings.TrimSpace(value))
		if e != nil {
			continue
		}
		if prefix.Masked().Contains(wanted.Addr()) && wanted.Bits() >= prefix.Bits() {
			return false, nil
		}
	}
	if len(input.NetworkAccess.AllowCIDRs) >= 128 {
		return false, refused("the policy's allow list is full", refusalProblem{Code: codeTooMany, Field: "spec.network_access.allow_cidrs", Received: len(input.NetworkAccess.AllowCIDRs), Limit: maxLimit(128, "entries"), Hint: "remove an unused allow entry from the policy before adding this network"})
	}
	input.NetworkAccess.AllowCIDRs = append(append([]string{}, input.NetworkAccess.AllowCIDRs...), network)
	sort.Strings(input.NetworkAccess.AllowCIDRs)
	return true, nil
}

// privateNetworkPrefix accepts one local network as an address or CIDR and
// returns its masked canonical form. Only a prefix inside the local client
// ranges (private, loopback or link-local) is accepted, so this route can
// never add a public range to an allow list.
func privateNetworkPrefix(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	var prefix netip.Prefix
	if parsed, e := netip.ParsePrefix(value); e == nil {
		prefix = parsed
	} else if ip, e := netip.ParseAddr(value); e == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		prefix = netip.PrefixFrom(ip, ip.BitLen())
	} else {
		return "", refused("provide a local network address or CIDR", refusalProblem{Code: codeInvalidValue, Field: "network", Received: raw, Hint: "use an address or CIDR inside a private, loopback or link-local range"})
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return "", refused("mapped IPv4 network is too broad", refusalProblem{Code: codeOutOfRange, Field: "network", Received: raw, Limit: rangeLimit(96, 128), Hint: "use an unmapped IPv4 network"})
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	if prefix.Bits() == 0 {
		return "", refused("all-address networks are not accepted", refusalProblem{Code: codeInvalidValue, Field: "network", Received: raw, Hint: "use a specific local network such as 192.168.10.0/24"})
	}
	prefix = prefix.Masked()
	if !localNetworkPrefix(prefix) {
		return "", refused("only a local network can be added to an allow list here", refusalProblem{Code: codeOutOfRange, Field: "network", Received: raw, Hint: "use a private, loopback or link-local address or CIDR"})
	}
	return prefix.String(), nil
}

// localNetworkPrefix reports whether the whole prefix is a local client
// address space: it lies inside one of the local networks the LAN
// classification uses.
func localNetworkPrefix(prefix netip.Prefix) bool {
	addr := prefix.Addr().Unmap()
	bits := prefix.Bits()
	for _, local := range localPeerPrefixes {
		if local.Addr().Is4In6() || local.Addr().Is4() != addr.Is4() {
			continue
		}
		if bits >= local.Bits() && local.Contains(addr) {
			return true
		}
	}
	return false
}

// privateNetworkAuditResource names the application, the network and the
// policies one allow-network action changed.
func privateNetworkAuditResource(siteID int64, network string, refs []privateNetworkAllowReference) string {
	ids := make([]string, 0, len(refs))
	for _, ref := range refs {
		ids = append(ids, strconv.FormatInt(ref.ID, 10))
	}
	return "site " + strconv.FormatInt(siteID, 10) + " network " + network + " policies " + strings.Join(ids, ",")
}
