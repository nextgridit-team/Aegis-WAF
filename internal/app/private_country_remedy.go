package app

import "net/netip"

// Private client addresses have no country, so a country rule that refuses
// unknown locations refuses them too (issue #1396). One reason and one remedy
// name this everywhere it is reported: the request explanation, the live
// summary the dashboard and agents read, and the dashboard notice.
const (
	privateCountryRefusalReason = "private_address_country_block"
	privateCountryRemedyCode    = "allow_local_network"
	privateCountryRemedyText    = "Private addresses have no country, so a policy that refuses unknown locations blocks them. Add the network to the policy's allow entries, or allow unknown locations."
	// privateCountryUnreliableRemedyText names the actual cause when the
	// decision ran on an unreliable identity: allow entries apply only to a
	// reliably resolved client address, so the allow-network action cannot fix
	// such a refusal.
	privateCountryUnreliableRemedyText = "The client address came from an unusable forwarding chain, so the decision used the proxy's own address and allow entries cannot apply. Fix the forwarding header or the trusted proxy configuration, or allow unknown locations."
	privateCountryAllowRoute           = "POST /api/policies/allow-private-network"
	privateCountryAuditAction          = "policy.private_network_allowed"
	// liveBlockKindCountry is the live-summary block kind code of a country
	// rule refusal (live_traffic_reason.go maps network:geo_block to it).
	liveBlockKindCountry = "country"
)

// explainRemedy is the one fix a request explanation names for a refusal that
// an administrator can undo: the reason is in the explanation's reasons list
// and this is the change that lets the client in.
type explainRemedy struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

// privateCountryRemedy returns the shared remedy object for a reliably
// resolved client address. A fresh value is returned every call so callers
// never share one pointer.
func privateCountryRemedy() *explainRemedy {
	return &explainRemedy{Code: privateCountryRemedyCode, Text: privateCountryRemedyText}
}

// privateCountryUnreliableRemedy names the same reason and remedy code for a
// refusal decided on an unreliable client identity, with text naming the
// forwarding chain that allow entries cannot apply to.
func privateCountryUnreliableRemedy() *explainRemedy {
	return &explainRemedy{Code: privateCountryRemedyCode, Text: privateCountryUnreliableRemedyText}
}

// privateCountryRefusal reports whether a network decision refused ip because
// the address is local and the country rule treats it as an unknown location.
// The recorded decision carries the observed country, so an unknown location
// on a local address is exactly the refusal this reason names.
func privateCountryRefusal(ip netip.Addr, decision, country string) bool {
	if decision != "geo_block" || country != "" || !ip.IsValid() {
		return false
	}
	return isLocalIP(ip.WithZone("").Unmap())
}

// applyPrivateCountryRemedy names the reason and the remedy on an explanation
// whose network layer refused a local address as an unknown location. A
// refusal decided on an unreliable identity still carries the reason, but its
// remedy names the unusable forwarding chain rather than a change that cannot
// take effect.
func (b *decisionBuilder) applyPrivateCountryRemedy(network networkAccessResult) bool {
	if !privateCountryRefusal(b.ev.clientIP, network.Decision, network.Country) {
		return false
	}
	b.addReason(privateCountryRefusalReason)
	if network.IdentityUnreliable {
		b.exp.Remedy = privateCountryUnreliableRemedy()
	} else {
		b.exp.Remedy = privateCountryRemedy()
	}
	return true
}

// liveIncidentAdviceInput is the incident one advice is asked for.
type liveIncidentAdviceInput struct {
	kind string
	lan  bool
	// unreliable marks a local country refusal decided on an unreliable
	// client identity, where the allow-network action cannot take effect.
	unreliable bool
}

// liveIncidentAdvice picks the advice for one live-summary incident: a local
// device refused by a country rule gets the shared private-address remedy, so
// the dashboard and agents read the same reason and fix as the explanation.
// An unreliable identity keeps the reason and names the cause without offering
// the allow-network action.
func liveIncidentAdvice(in liveIncidentAdviceInput) liveSummaryAdvice {
	if in.lan && in.kind == liveBlockKindCountry {
		if in.unreliable {
			return liveSummaryAdvice{
				Code:   privateCountryRemedyCode,
				Reason: privateCountryRefusalReason,
				Text:   privateCountryUnreliableRemedyText,
			}
		}
		return liveSummaryAdvice{
			Code:      privateCountryRemedyCode,
			Reason:    privateCountryRefusalReason,
			Text:      privateCountryRemedyText,
			Operation: privateCountryAllowRoute,
		}
	}
	if in.lan {
		return liveLANAdvice()
	}
	return liveAdviceForKind(in.kind)
}
