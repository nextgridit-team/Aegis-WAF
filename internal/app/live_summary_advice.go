package app

// The summary's advice and conclusions. One server-side table maps every kind
// from live_traffic_reason.go to an advice code, its text and the operation
// that would carry it out. Nothing here changes anything: the advice names a
// later, separately authorized action (a simulation, a request read).

const (
	liveSummaryMinutesDefault = 5

	liveIncidentLevelRaised = "raised"
	liveIncidentLevelAttack = "attack"

	liveStatusStateQuiet  = "quiet"
	liveStatusStateRaised = "raised"
	liveStatusStateAttack = "attack"

	liveStatusQuiet       = "quiet"
	liveStatusAboveUsual  = "above_usual"
	liveStatusBlockedLAN  = "blocked_from_lan"
	liveStatusUnderAttack = "under_attack"
)

// liveSummaryAdvice is one advice code with its text and the named operation
// that would carry it out.
type liveSummaryAdvice struct {
	Code      string `json:"code"`
	Reason    string `json:"reason,omitempty"`
	Text      string `json:"text"`
	Operation string `json:"operation,omitempty"`
}

// liveAdviceForKind returns the advice for one internet incident kind. The
// text uses only configured names, codes and counts; it never embeds request
// text.
func liveAdviceForKind(kind string) liveSummaryAdvice {
	switch kind {
	case "login_guessing":
		return liveSummaryAdvice{
			Code:      "strengthen_login",
			Text:      "Turn on two-step sign-in for this application if it is off, and consider simulating a longer block on the main address.",
			Operation: "simulate_rule_impact",
		}
	case "scanner_probes":
		return liveSummaryAdvice{
			Code:      "monitor_scanner",
			Text:      "Scanner probes are common on a public address. Keep the applications up to date.",
			Operation: "get_request_details",
		}
	case "bad_bots":
		return liveSummaryAdvice{
			Code:      "monitor_bots",
			Text:      "Nothing to do unless the bot traffic slows the application down.",
			Operation: "get_request_details",
		}
	case "country":
		return liveSummaryAdvice{
			Code:      "review_country_policy",
			Text:      "Decide whether this application should refuse this country, and simulate the change before applying it.",
			Operation: "simulate_rule_impact",
		}
	case "access_rule":
		return liveSummaryAdvice{
			Code:      "review_access_rule",
			Text:      "Check which access rule blocks this address, and simulate any change before applying it.",
			Operation: "simulate_rule_impact",
		}
	case "custom_rule":
		return liveSummaryAdvice{
			Code:      "review_custom_rule",
			Text:      "Check whether this custom rule may be blocking legitimate clients, and simulate a narrower exclusion or rollback.",
			Operation: "simulate_rule_impact",
		}
	case "client_risk", "rate_limit", "api_contract":
		return liveSummaryAdvice{
			Code:      "review_policy",
			Text:      "Open one blocked request to see the recorded decision, then check the policy setting that stopped it.",
			Operation: "get_request_details",
		}
	default:
		return liveSummaryAdvice{
			Code:      "review_request",
			Text:      "Open one blocked request to see the rule that matched before changing protection.",
			Operation: "get_request_details",
		}
	}
}

// liveLANAdvice is the advice for a blocked device on the local network.
func liveLANAdvice() liveSummaryAdvice {
	return liveSummaryAdvice{
		Code:      "identify_device",
		Text:      "Find out which device on your network is being blocked, then decide whether a rule is too strict.",
		Operation: "GET /api/live-traffic/applications/{id}",
	}
}

// liveQuietAdvice is the advice when no incident is reported.
func liveQuietAdvice() liveSummaryAdvice {
	return liveSummaryAdvice{Code: "none", Text: "No action needed."}
}

// liveFalsePositiveAdvice is the advice for a group of blocks that one shape
// shares across several clients.
func liveFalsePositiveAdvice() liveSummaryAdvice {
	return liveSummaryAdvice{
		Code:      "review_false_positive",
		Text:      "One shape blocked across several clients may be a false positive; check the rule and simulate a narrower exception.",
		Operation: "simulate_rule_impact",
	}
}

// liveIncidentLevelInput is the status comparison input of one incident kind:
// its last-minute count, the usual value of the applications it touched, and
// whether it is a local incident while LAN blocking is flagged.
type liveIncidentLevelInput struct {
	count      int64
	usual      float64
	lan        bool
	lanFlagged bool
}

// liveIncidentLevel applies the status limits of traffic_status.go to one
// incident kind's last-minute count and the usual value of the applications
// it touched. A LAN incident follows the blocked_from_lan rule.
func liveIncidentLevel(in liveIncidentLevelInput) string {
	if in.lan {
		if in.count >= 1 && in.lanFlagged {
			return liveIncidentLevelRaised
		}
		return ""
	}
	if in.count >= underAttackMin && float64(in.count) > in.usual*underAttackMultiple {
		return liveIncidentLevelAttack
	}
	if in.count >= aboveUsualMin && float64(in.count) > in.usual*aboveUsualMultiple {
		return liveIncidentLevelRaised
	}
	return ""
}

// liveStatusFor combines the incident levels into one status state and code.
// The worst incident decides; the code is the stable reason.
func liveStatusFor(incidents []liveSummaryIncident) (string, string) {
	state, code := liveStatusStateQuiet, liveStatusQuiet
	for _, incident := range incidents {
		if incident.Level == liveIncidentLevelAttack {
			return liveStatusStateAttack, liveStatusUnderAttack
		}
		if incident.Level == liveIncidentLevelRaised {
			if state == liveStatusStateQuiet {
				state = liveStatusStateRaised
				if incident.LAN {
					code = liveStatusBlockedLAN
				} else {
					code = liveStatusAboveUsual
				}
			}
		}
	}
	return state, code
}
