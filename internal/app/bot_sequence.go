package app

import "time"

// Endpoint sequences (bot intelligence stage 2, issue #366). Per application
// the store learns which endpoint class follows which from allowed, unflagged
// traffic that produced no stage 2 signal (the field learning poisoning bar),
// bounded to 256 classes and 2,048 transitions per application, and expires
// the learned model after 24 hours without traffic. Three signals score a
// session against it:
//
//   - bot_improbable_transition: the request moves from an established
//     endpoint (at least 20 learned transitions out of it) to a known
//     endpoint the application was never seen to reach from there;
//   - bot_enumeration_walk: eight or more consecutive requests whose path is
//     the same prefix with an incrementing numeric last segment, no more than
//     five seconds apart;
//   - bot_credential_stuffing: five or more failed (401/403) state-changing
//     requests to the same endpoint class within the session.
//
// The session state the last two read lives in botIntelSession (see
// bot_session.go); the learned model lives here.

const (
	// botTransitionTTL is the retention of an application's learned model.
	botTransitionTTL = 24 * time.Hour
	// botTransitionClassesPerSite bounds learned endpoint classes.
	botTransitionClassesPerSite = 256
	// botTransitionPairsPerSite bounds learned class-to-class transitions.
	botTransitionPairsPerSite = 2048
	// botTransitionFromFloor and botTransitionToFloor are how many learned
	// transitions must leave the source and arrive at the destination before
	// a new transition between them is improbable.
	botTransitionFromFloor = 20
	botTransitionToFloor   = 5
	// botEnumerationSteps is the walk length that trips the enumeration
	// signal.
	botEnumerationSteps = 8
	// botWalkMaxGap is the longest interval between two enumeration steps.
	botWalkMaxGap = 5 * time.Second
	// botCredentialFailures is the failed-login count that trips the
	// credential-stuffing signal.
	botCredentialFailures = 5
)

// sequenceSignals evaluates the three endpoint sequence heuristics for one
// request and advances the session's walk and failure state.
func (s *botIntelSite) sequenceSignals(session *botIntelSession, req botIntelRequest, now time.Time) []string {
	var out []string
	if signal := s.improbableTransition(session, req); signal != "" {
		out = append(out, signal)
	}
	if signal := session.walkSignal(req, now); signal != "" {
		out = append(out, signal)
	}
	if signal := session.credentialSignal(req); signal != "" {
		out = append(out, signal)
	}
	return out
}

// botIntelClassUsable reports whether an endpoint class can take part in the
// learned model: the path-class overflow bucket ("other") stands for many
// unrelated paths, so neither a transition out of it nor into it says
// anything about an application's navigation.
func botIntelClassUsable(class string) bool {
	return class != "" && class != pathClassOverflow
}

// improbableTransition reports whether this request is a transition from a
// well-established endpoint (at least 20 learned transitions out of it) to a
// known, established endpoint (at least 5 learned arrivals) the application
// never saw reached from there. It fires at most once per session.
func (s *botIntelSite) improbableTransition(session *botIntelSession, req botIntelRequest) string {
	if !botIntelClassUsable(session.prevClass) || !botIntelClassUsable(req.class) || session.prevClass == req.class || session.flags["bot_improbable_transition"] {
		return ""
	}
	if s.fromCount[session.prevClass] < botTransitionFromFloor || s.inCount[req.class] < botTransitionToFloor {
		return ""
	}
	if !s.classes[session.prevClass] || !s.classes[req.class] || s.trans[botTransitionKey(session.prevClass, req.class)] > 0 {
		return ""
	}
	return session.flag("bot_improbable_transition")
}

// learn folds one allowed, unflagged transition into the application's model,
// holding the class and pair caps.
func (s *botIntelSite) learn(session *botIntelSession, req botIntelRequest) {
	if !botIntelClassUsable(session.prevClass) || !botIntelClassUsable(req.class) {
		return
	}
	key := botTransitionKey(session.prevClass, req.class)
	if _, known := s.trans[key]; !known && len(s.trans) >= botTransitionPairsPerSite {
		return
	}
	if !s.classes[req.class] && len(s.classes) >= botTransitionClassesPerSite {
		return
	}
	s.trans[key]++
	s.classes[session.prevClass] = true
	s.classes[req.class] = true
	s.fromCount[session.prevClass]++
	s.inCount[req.class]++
	s.transAt = s.at
}

// botTransitionKey names one class-to-class transition without a separator
// either class can contain.
func botTransitionKey(from, to string) string {
	return from + "\x00" + to
}

// walkSignal advances the session's enumeration walk with this request and
// returns the enumeration signal when the walk reaches its length, at most
// once per session.
func (s *botIntelSession) walkSignal(req botIntelRequest, now time.Time) string {
	extended := s.updateWalk(req.path, now)
	if !extended || s.walkSteps < botEnumerationSteps || s.flags["bot_enumeration_walk"] {
		return ""
	}
	return s.flag("bot_enumeration_walk")
}

// credentialSignal counts failed state-changing requests to one endpoint
// class and returns the credential-stuffing signal at the fifth, at most once
// per session.
func (s *botIntelSession) credentialSignal(req botIntelRequest) string {
	if !botMutationMethod(req.method) || !req.upstream || (req.status != 401 && req.status != 403) {
		return ""
	}
	if s.authClass == req.class {
		s.authFails++
	} else {
		s.authClass, s.authFails = req.class, 1
	}
	if s.authFails < botCredentialFailures || s.flags["bot_credential_stuffing"] {
		return ""
	}
	return s.flag("bot_credential_stuffing")
}
