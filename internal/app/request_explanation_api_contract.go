package app

import "net/http"

// Request decision explanation for optional API contract enforcement (#593
// stage 2). The live request path validates the contract after the method
// policy and trap checks and before managed inspection, so the explanation
// evaluates the same layer in the same position. A recorded request does not
// retain the full request body, so a recorded request under enforcement keeps
// that layer unknown rather than guessing.
func (b *decisionBuilder) applyAPIContract() {
	validator := b.ev.snapshot.contracts[b.ev.route.site.ID]
	if validator == nil {
		return
	}
	settings := b.ev.snapshot.contractEnforcement[b.ev.route.site.ID]
	if b.ev.recorded || b.ev.request == nil {
		if settings.blocksAnything() {
			b.addLayer(explainLayer{Layer: "api_contract", Outcome: "unknown", Mode: contractEnforcementBlock, Reason: "request_content_unknown"})
			b.addUnknown("api_contract", "retained evidence does not contain the full request")
		}
		return
	}
	if b.skipAPIContractExplanation() {
		return
	}
	observation := validator.observeRequest(b.ev.request)
	observation = contractEnforcedObservation(settings, observation)
	if len(observation.Violations) == 0 {
		return
	}
	b.recordAPIContractObservation(settings, observation)
}

func (b *decisionBuilder) skipAPIContractExplanation() bool {
	return b.networkBypass || b.trapHit || b.protectionBlocked || b.customBlocked || b.emergencyBlocked || b.methodBlocked
}

func (b *decisionBuilder) recordAPIContractObservation(settings contractEnforcementSettings, observation contractEndpointObservation) {
	if len(contractBlockingViolations(settings, observation)) > 0 {
		b.addLayer(explainLayer{Layer: "api_contract", Outcome: "block", Mode: contractEnforcementBlock, Reason: "api_contract_violation"})
		b.addMatched(explainMatch{Field: "endpoint", Key: observation.Method + " " + observation.Path})
		b.addBlock("api_contract", "api_contract_violation", http.StatusForbidden)
		return
	}
	mode := contractEnforcementObserve
	reason := "api_contract_violation"
	if contractEnforcementClassBlocked(settings, observation) {
		mode, reason = contractEnforcementBlock, "api_contract_exception"
	}
	b.addLayer(explainLayer{Layer: "api_contract", Outcome: "observe", Mode: mode, Reason: reason})
}

func contractEnforcementClassBlocked(settings contractEnforcementSettings, observation contractEndpointObservation) bool {
	for _, violation := range observation.Violations {
		if settings.blocksRule(violation.Rule) {
			return true
		}
	}
	return false
}
