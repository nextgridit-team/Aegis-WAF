package app

import "strings"

// Operation discovery metadata for #1388. Each catalog operation carries the
// application-boundary mechanism its route enforces, plus the other boundary
// restrictions that can refuse a call after scope visibility: tighten-only
// limits, handler ownership checks, payload checks and simulation receipts.
// The classification reads the same route tables and tighten-only allowlist
// the request path enforces, and TestOperationDiscoveryClassificationMatchesEnforcement
// pins the tables to that enforcement so discovery cannot drift from it.
const (
	agentRestrictionWorkspaceOnly      = "workspace_only"
	agentRestrictionApplicationPath    = "application_path"
	agentRestrictionApplicationTarget  = "application_target"
	agentRestrictionApplicationPayload = "application_payload"
	agentRestrictionApplicationQuery   = "application_query_filter"
	agentRestrictionApplicationFilter  = "application_filtered"

	agentRestrictionSimulationReceipt      = "simulation_receipt"
	agentRestrictionTightenRefused         = "tighten_only_refused"
	agentRestrictionTightenOwnership       = "tighten_only_ownership"
	agentRestrictionTightenNonLoosening    = "tighten_only_non_loosening"
	agentRestrictionTightenApplications    = "tighten_only_applications"
	agentRestrictionTightenBounded         = "tighten_only_bounded"
	agentRestrictionTightenCaps            = "tighten_only_caps"
	agentRestrictionManagementReadExcluded = "management_read_excluded"
)

// agentOperationApplicationRestriction classifies how a route resolves the
// applications it touches. It mirrors scopeTargets' lookup order so a scoped
// key's refusal matches the metadata an agent read.
func agentOperationApplicationRestriction(pattern string) string {
	switch {
	case pattern == "POST /api/request-explanations":
		return agentRestrictionApplicationTarget
	case adminPathSiteRoutes[pattern]:
		return agentRestrictionApplicationPath
	case adminObjectSiteExists(pattern):
		return agentRestrictionApplicationTarget
	case adminBodySiteRoutes[pattern]:
		return agentRestrictionApplicationPayload
	case adminScopedReadRoutes[pattern]:
		return agentRestrictionApplicationFilter
	case adminQuerySiteRoutes[pattern]:
		return agentRestrictionApplicationQuery
	default:
		return agentRestrictionWorkspaceOnly
	}
}

// adminObjectSiteExists reports whether an object-resolved route is in the
// scope table.
func adminObjectSiteExists(pattern string) bool {
	_, ok := adminObjectSiteRoutes[pattern]
	return ok
}

// agentOperationTightenRestrictions returns the additional restrictions a
// tighten-only key meets on an allowed write route. Routes outside the
// allowlist are refused before the handler; make-permanent is allowlisted but
// the handler refuses it for tighten-only keys.
func agentOperationTightenRestrictions(pattern string) []string {
	method, _, _ := strings.Cut(pattern, " ")
	if method == "GET" || method == "HEAD" {
		return nil
	}
	if !agentTightenWriteRoutes[pattern] || pattern == "POST /api/emergency-rules/{id}/make-permanent" {
		return []string{agentRestrictionTightenRefused}
	}
	return append([]string{}, agentTightenHandlerRestrictions[pattern]...)
}

// agentTightenHandlerRestrictions maps each allowlisted tighten-only write to
// the fine-grained checks its handler applies. Every allowlisted write has an
// entry; the empty slice marks a route whose handler adds no boundary check
// beyond target scope.
var agentTightenHandlerRestrictions = map[string][]string{
	"POST /api/rules":                                      {},
	"POST /api/rules/replay":                               {},
	"POST /api/protection-check":                           {},
	"PUT /api/rules/{id}":                                  {agentRestrictionTightenOwnership, agentRestrictionTightenNonLoosening, agentRestrictionTightenBounded},
	"DELETE /api/rules/{id}":                               {agentRestrictionTightenOwnership},
	"POST /api/rules/{id}/activate":                        {agentRestrictionTightenBounded, agentRestrictionTightenCaps},
	"POST /api/rules/{id}/disable":                         {agentRestrictionTightenOwnership},
	"POST /api/rules/{id}/rollback":                        {agentRestrictionTightenOwnership, agentRestrictionTightenNonLoosening},
	"PUT /api/policies/{id}":                               {agentRestrictionTightenNonLoosening, agentRestrictionTightenApplications},
	"POST /api/policies/{id}/edits":                        {agentRestrictionTightenNonLoosening, agentRestrictionTightenApplications},
	"POST /api/temporary-blocks":                           {agentRestrictionTightenBounded, agentRestrictionTightenCaps},
	"POST /api/temporary-blocks/{id}/cancel":               {agentRestrictionTightenOwnership},
	"POST /api/attacker-group-actions/preview":             {},
	"POST /api/attacker-group-actions":                     {agentRestrictionTightenBounded, agentRestrictionTightenCaps},
	"POST /api/attacker-group-actions/{id}/extend":         {agentRestrictionTightenOwnership, agentRestrictionTightenBounded},
	"POST /api/attacker-group-actions/{id}/end":            {agentRestrictionTightenOwnership},
	"POST /api/attacker-group-actions/{id}/members":        {agentRestrictionTightenOwnership, agentRestrictionTightenCaps},
	"POST /api/attacker-group-actions/{id}/members/remove": {agentRestrictionTightenOwnership},
	"POST /api/emergency-rules":                            {agentRestrictionTightenBounded, agentRestrictionTightenCaps},
	"POST /api/emergency-rules/{id}/extend":                {agentRestrictionTightenOwnership, agentRestrictionTightenBounded},
	"POST /api/emergency-rules/{id}/cancel":                {agentRestrictionTightenOwnership},
	"POST /api/emergency-rules/{id}/make-permanent":        {agentRestrictionTightenRefused},
}

// agentOperationRestrictions returns every restriction tag that applies to
// one catalog operation, in a stable order.
func agentOperationRestrictions(pattern string) []string {
	out := []string{agentOperationApplicationRestriction(pattern)}
	out = append(out, agentOperationTightenRestrictions(pattern)...)
	if requiresRuleSimulation(pattern) {
		out = append(out, agentRestrictionSimulationReceipt)
	}
	if agentReadExclusions[pattern] {
		out = append(out, agentRestrictionManagementReadExcluded)
	}
	return out
}

// agentRestrictionHelp explains each restriction tag in the discovery
// response. The response repeats this legend so a client can act on any tag
// without another call.
var agentRestrictionHelp = map[string]string{
	agentRestrictionWorkspaceOnly:      "Application-scoped key refused; use a workspace-wide key.",
	agentRestrictionApplicationPath:    "Path application id must be inside application_scope.",
	agentRestrictionApplicationTarget:  "Resolved applications (path, request or body) must be inside application_scope.",
	agentRestrictionApplicationPayload: "Body applications must be inside application_scope.",
	agentRestrictionApplicationQuery:   "Scoped key must pass in-scope site_id; unfiltered reads are refused.",
	agentRestrictionApplicationFilter:  "Results narrow to application_scope; out-of-scope site_id refused.",

	agentRestrictionSimulationReceipt:      "Needs a fresh simulate_rule_impact receipt (428 otherwise).",
	agentRestrictionTightenRefused:         "Tighten-only key refused before the handler.",
	agentRestrictionTightenOwnership:       "Tighten-only key may only change entries it created.",
	agentRestrictionTightenNonLoosening:    "Tighten-only save must not loosen protection or exceed caps.",
	agentRestrictionTightenApplications:    "Tighten-only key cannot remove policy applications.",
	agentRestrictionTightenBounded:         "Tighten-only block lifetimes are bounded by its caps.",
	agentRestrictionTightenCaps:            "Tighten-only active blocks count against max_active_blocks.",
	agentRestrictionManagementReadExcluded: "Use management_operation; management_read refuses this route.",
}

// agentRestrictionLegend returns the help entries for every tag the catalog
// can emit, so the discovery response explains itself. A map marshaled by
// encoding/json sorts keys, keeping the response deterministic.
func agentRestrictionLegend() map[string]string {
	return agentRestrictionHelp
}
