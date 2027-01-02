package app

import "time"

// recordAccessEvent joins the late-arriving signals (client risk, managed
// inspection results, connection limits) onto the request's signal list and
// enqueues the access row once the response is complete. Public defers it.
func (f *requestFlow) recordAccessEvent() {
	f.recordCloudflareAutoBlock(time.Now())
	// Bot intelligence stage 2 runs first: its signals are computed once the
	// response status is known, and the client risk update below reads them
	// on the same request.
	f.observeBotIntelligence()
	f.appendClientRiskSignals()
	f.observeFieldLearning()
	f.signals = append(f.signals, managedResultSignals(f.managedResult)...)
	f.appendConnectionSignals()
	f.enqueueAccessEvent(f.buildAccessEvent())
}

// observeFieldLearning feeds the learning observer (#326, stage 1) for allowed
// requests only: a request Aegis blocked or flagged teaches nothing, so a
// poisoned or hostile stream cannot shape a declaration. The fold happens
// here, off the response path; the store keeps shapes and counts only.
func (f *requestFlow) observeFieldLearning() {
	policy := f.policy
	if policy == nil || policy.FieldLearning == nil || policy.FieldLearning.Mode != "observe" {
		return
	}
	if f.managedResult.LearningFields == nil || f.requestTeachesNothing() {
		return
	}
	window := time.Duration(policy.FieldLearning.WindowSeconds) * time.Second
	f.app.learning().observe(learningObservation{site: f.rt.site.ID, method: f.r.Method, path: normalizePathClass(f.path), client: f.app.learningClientKey(f.rt.site.ID, f.clientIP), fields: f.managedResult.LearningFields, window: window})
	// The captured values are consumed: the store keeps shapes and counts
	// only, and the transient snapshot does not outlive the fold.
	f.managedResult.LearningFields = nil
}

// requestTeachesNothing reports whether this request must stay out of the
// learning store: anything Aegis blocked or flagged (the poisoning-resistance
// bar of #326) — a hostile or poisoned stream cannot shape a declaration. A
// managed-signature rule hit counts as flagged even when the signatures only
// observe, and so does any custom-rule result on the access row (an observe
// action still records that the operator's rule matched), so a request whose
// field carries suspicious content never teaches.
func (f *requestFlow) requestTeachesNothing() bool {
	return f.blocked || f.temporaryBlocked || f.protectionBlocked || f.managedBlocked || f.botBlocked || f.methodBlocked || f.queryBlocked || f.contractBlocked || f.websocketBlocked ||
		f.network.Blocked || f.botDecision.Score > 0 || len(f.managedResult.RuleIDs) > 0 || len(f.results) > 0
}

// appendClientRiskSignals applies this request's contributions to client risk
// scoring (stage 2, docs/client-risk-scoring.md) once the response is
// complete. The update runs off the response path; its signals join the
// access row (risk_elevated at the log tier, plus availability and capacity
// degradation) before the event is built. In enforce mode, when the
// request-time tier evaluation ran it applied the request-time contributions
// already, so the deferred update carries the response-time contributions
// only: the upstream 4xx and the bot-challenge failure (the same evidence the
// observe path reads — the challenge's outcome is known only once the
// response is written, and the weight-8 failure is what escalates a
// challenge-ignoring bot to the block tier; riskMarkChallengeFailure
// attributes it once per challenge id). When the tier evaluation did not run
// — an earlier stage refused the request — the deferred update also carries
// that request's request-time contributions once, as the branch below
// records.
func (f *requestFlow) appendClientRiskSignals() {
	policy := f.policy
	if policy == nil || policy.ClientRisk == nil {
		return
	}
	// A request refused by a country or address-list block, or by the
	// temporary-block overlay, contributes nothing: those are standing
	// decisions, and scoring their refused traffic would let a standing
	// block keep feeding the client's record in both modes.
	if f.network.Blocked || f.temporaryBlocked {
		return
	}
	switch policy.ClientRisk.Mode {
	case "observe":
		contrib := clientRiskEvidence{path: f.path, signals: f.signals, managedRuleHits: len(f.managedResult.RuleIDs), challengeFailed: f.botDecision.ChallengeFailed, status: f.rec.status, responseSource: f.rec.responseSource}
		f.signals = append(f.signals, f.app.accumulateClientRisk(f.r, clientRiskRequest{cfg: policy.ClientRisk, site: f.rt.site.ID, clientIP: f.clientIP, fingerprint: f.fingerprint, reliable: f.reliableIdentity, counts: contrib.counts()})...)
	case "enforce":
		counts := clientRiskResponseCounts(f.rec.status, f.rec.responseSource, f.botDecision, f.signals)
		if !f.riskEvaluated {
			// The request-time ladder did not run (an earlier stage refused
			// or bypassed it), so the deferred update carries the
			// request-time contributions too: the refused attack still
			// counts once, like observe mode counts it.
			counts = addRiskCounts(counts, clientRiskRequestCounts(f.path, len(f.managedResult.RuleIDs), f.signals))
		}
		f.signals = append(f.signals, f.app.accumulateClientRisk(f.r, clientRiskRequest{cfg: policy.ClientRisk, site: f.rt.site.ID, clientIP: f.clientIP, fingerprint: f.fingerprint, reliable: f.reliableIdentity, counts: counts})...)
	}
}

// appendConnectionSignals folds the connection-limit verdicts into the
// signal list; an enforced duration or idle limit also marks the request
// blocked on the access row even though the response is already written.
func (f *requestFlow) appendConnectionSignals() {
	state := f.connectionState
	if state == nil {
		return
	}
	if state.overCapacity {
		f.signals = append(f.signals, "connection_limit_exceeded")
	}
	if state.durationExceeded.Load() {
		f.signals = append(f.signals, "upstream_duration_exceeded")
		if state.enforce {
			f.protectionBlocked = true
		}
	}
	if state.idleExceeded.Load() {
		f.signals = append(f.signals, "upstream_idle_timeout")
		if state.enforce {
			f.protectionBlocked = true
		}
	}
}

// buildAccessEvent assembles the access row for the completed request,
// applies the capture policy's evidence settings, and observes it.
func (f *requestFlow) buildAccessEvent() accessEvent {
	signals := f.signals
	if f.applicationAccessException {
		signals = append(append([]string{}, signals...), "application_access_exception")
	}
	if applicationIdentityHeaderStateFrom(f.r).SignedIn {
		signals = append(append([]string{}, signals...), "application_session")
	}
	event := accessEvent{host: hostField(f.r.Host), siteName: f.rt.site.Name, localGeo: f.s.localGeo, responseSource: f.rec.responseSource, regions: f.app.regions.Load(), network: f.network, at: time.Now(), site: f.rt.site.ID, method: f.r.Method, status: f.rec.status, duration: time.Since(f.start).Milliseconds(), upstreamUS: f.upstreamUS, peer: f.clientIP.String(), pathClass: f.app.pathClasses.classify(f.rt.site.ID, f.path), results: f.results, violations: f.violations, contractMethod: f.contractMethod, contractPath: f.contractPath, contractDeclared: f.contractDeclared, geo: f.s.geo, clientIP: f.clientIP, blocked: f.network.Blocked || f.blocked || f.temporaryBlocked || f.protectionBlocked || f.managedBlocked || f.botBlocked || f.methodBlocked || f.queryBlocked || f.contractBlocked || f.websocketRefused || f.websocketBlocked, bot: f.botDecision, signals: signals, exemptions: f.exemptions, policyID: f.policyID, policyRevision: f.policyRevision, policyName: f.policyName, managed: f.managedResult, requestID: f.requestID, fingerprint: f.fingerprint, websocket: f.websocketAccessLog()}
	f.app.prom.observeEvent(event)
	f.app.assignAccessSequence(&event)
	if f.app.cfg.SecurityEventUserAgent {
		event.includeUserAgent = true
		event.userAgent = sanitizeSecurityEventUserAgent(f.r.UserAgent())
	}
	if capture := f.s.capture[f.rt.site.ID]; capture != nil {
		event.securityDisabled = capture.Settings.SecurityEventsDisabled
		event.securitySamples = capture.Settings.SecuritySamples
	}
	if f.network.GeoChecked {
		event.country = f.network.Country
		event.geo = nil
	}
	return event
}

// enqueueAccessEvent hands the access row to the logging goroutine, dropping
// the row (and its evidence) when the channel is full rather than delaying
// the response.
func (f *requestFlow) enqueueAccessEvent(event accessEvent) {
	a := f.app
	if len(a.access) >= cap(a.access) {
		f.evidence.discard()
		a.loss.recordQueueFull(1)
		a.stdoutDropped.Add(1)
		return
	}
	event.prepareEvidence = f.evidence.finish()
	if f.evidence != nil {
		event.releaseEvidence = f.evidence.release
	}
	select {
	case a.access <- event:
	default:
		f.evidence.release()
		a.loss.recordQueueFull(1)
		a.stdoutDropped.Add(1)
	}
}

// managedResultSignalSpec pairs a managed-inspection outcome with the signal
// it adds to the access row. Order matters: the specs run in the order the
// access row lists the signals in.
type managedResultSignalSpec struct {
	hit   func(*managedSignatureResult) bool
	label func(*managedSignatureResult) string
}

// fixedLabel wraps a constant signal name as a spec label.
func fixedLabel(name string) func(*managedSignatureResult) string {
	return func(*managedSignatureResult) string { return name }
}

// hasNonRichTextDeclarationWaiver reports whether a declaration other than
// rich-text waived weight. Rich-text keeps its original rich_text_waived
// signal; the other content types add field_declaration_waived (#230).
func hasNonRichTextDeclarationWaiver(m *managedSignatureResult) bool {
	for _, waiver := range m.FieldDeclarationWaivers {
		if waiver.ContentType != "rich-text" {
			return true
		}
	}
	return false
}

// responseInspectionSignal maps a response-inspection state to its access
// row signal; empty means the state adds no signal.
func responseInspectionSignal(state string) string {
	switch state {
	case "partial", "body_limit", "argument_limit", "error", "read_error_or_timeout", "unsupported_encoding", "stream_busy", "stream_error", "stream_unavailable":
		return "response_inspection_" + state
	}
	return ""
}

// managedResultSignalSpecs lists every managed-inspection outcome that adds
// an access-row signal, in report order.
var managedResultSignalSpecs = []managedResultSignalSpec{
	{hit: func(m *managedSignatureResult) bool { return len(m.RuleIDs) > 0 }, label: fixedLabel("managed_signature")},
	{hit: func(m *managedSignatureResult) bool { return len(m.Decoded) > 0 }, label: fixedLabel("decoded_signature")},
	{hit: func(m *managedSignatureResult) bool { return len(m.SAMLConfirmed) > 0 }, label: fixedLabel("saml_confirmed")},
	{hit: func(m *managedSignatureResult) bool { return m.XML != nil }, label: func(m *managedSignatureResult) string { return "xml_" + m.XML.Kind }},
	{hit: func(m *managedSignatureResult) bool { return len(m.ProseWaived) > 0 }, label: fixedLabel("prose_unconfirmed")},
	{hit: func(m *managedSignatureResult) bool { return len(m.PlaceholderWaived) > 0 }, label: fixedLabel("placeholder_confirmed")},
	{hit: func(m *managedSignatureResult) bool { return len(m.TemplateWaived) > 0 }, label: fixedLabel("template_confirmed")},
	{hit: func(m *managedSignatureResult) bool { return len(m.SearchWaived) > 0 }, label: fixedLabel("search_confirmed")},
	{hit: func(m *managedSignatureResult) bool { return len(m.GraphQLWaived) > 0 }, label: fixedLabel("graphql_confirmed")},
	{hit: func(m *managedSignatureResult) bool { return len(m.RichTextWaived) > 0 }, label: fixedLabel("rich_text_waived")},
	{hit: func(m *managedSignatureResult) bool { return hasNonRichTextDeclarationWaiver(m) }, label: fixedLabel("field_declaration_waived")},
	{hit: func(m *managedSignatureResult) bool { return len(m.MarkupWaived) > 0 }, label: fixedLabel("markup_confirmed")},
	{hit: func(m *managedSignatureResult) bool { return len(m.XMLDocumentWaived) > 0 }, label: fixedLabel("xml_document_confirmed")},
	{hit: func(m *managedSignatureResult) bool { return len(m.UploadNameWaived) > 0 }, label: fixedLabel("upload_name_confirmed")},
	{hit: func(m *managedSignatureResult) bool { return len(m.ImageWaived) > 0 }, label: fixedLabel("image_confirmed")},
	{hit: func(m *managedSignatureResult) bool { return len(m.DomainWaived) > 0 }, label: fixedLabel("domain_confirmed")},
	{hit: func(m *managedSignatureResult) bool { return len(m.ODataWaived) > 0 }, label: fixedLabel("odata_confirmed")},
	{hit: func(m *managedSignatureResult) bool { return len(m.HeaderFields) > 0 }, label: fixedLabel("header_signature")},
	{hit: func(m *managedSignatureResult) bool { return len(m.PathFields) > 0 }, label: fixedLabel("path_signature")},
	{hit: func(m *managedSignatureResult) bool { return m.RequestBodyError != "" }, label: fixedLabel("request_body_parse_error")},
	{hit: func(m *managedSignatureResult) bool {
		return m.Inspection != "" && m.Inspection != "complete" && m.Inspection != "headers"
	}, label: fixedLabel("signature_inspection_incomplete")},
	{hit: func(m *managedSignatureResult) bool { return responseInspectionSignal(m.ResponseInspection) != "" }, label: func(m *managedSignatureResult) string { return responseInspectionSignal(m.ResponseInspection) }},
}

// managedResultSignals lists the access-row signals a managed-signature
// inspection result contributes, in report order.
func managedResultSignals(m managedSignatureResult) []string {
	signals := []string{}
	for _, spec := range managedResultSignalSpecs {
		if spec.hit(&m) {
			signals = append(signals, spec.label(&m))
		}
	}
	return signals
}
