package app

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const explanationTimeout = 30 * time.Second

// explainAPI registers the read-only request decision explanation route.
func explainAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("POST /api/request-explanations", a.wrap(true, a.explainRequest))
}

func init() { registerRoutes(explainAPI) }

func (a *App) explainRequest(w http.ResponseWriter, r *http.Request, _ identity) error {
	var input explainRequestInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	if e := validateExplainInput(input); e != nil {
		return e
	}
	snapshot := a.active.Load()
	if snapshot == nil {
		return apiError{503, "configuration unavailable"}
	}
	ctx, cancel := context.WithTimeout(r.Context(), explanationTimeout)
	defer cancel()
	release, e := a.acquireExplanationWork()
	if e != nil {
		return e
	}
	defer release()
	result, e := a.explainInput(ctx, snapshot, input)
	if e != nil {
		return e
	}
	respond(w, 200, result)
	return nil
}

func validateExplainInput(input explainRequestInput) error {
	if input.ID < 0 {
		return invalid("id must be a positive request log id")
	}
	if input.ID != 0 && input.Request != nil {
		return invalid("provide either id or request, not both")
	}
	if input.ID == 0 && input.Request == nil {
		return invalid("provide id or request")
	}
	return nil
}

func (a *App) acquireExplanationWork() (func(), error) {
	if a.explanationWork == nil {
		return func() {}, nil
	}
	select {
	case a.explanationWork <- struct{}{}:
		return func() { <-a.explanationWork }, nil
	default:
		return nil, apiError{429, "request explanation capacity busy; retry"}
	}
}

func (a *App) explainInput(ctx context.Context, snapshot *snapshot, input explainRequestInput) (requestExplanation, error) {
	if input.ID != 0 {
		return a.explainRecordedRequest(ctx, snapshot, input.ID)
	}
	return a.explainSyntheticRequest(ctx, snapshot, *input.Request)
}

func (a *App) explainSyntheticRequest(ctx context.Context, snapshot *snapshot, spec explainRequestSpec) (requestExplanation, error) {
	if e := validateExplainSpec(spec); e != nil {
		return requestExplanation{}, e
	}
	method, e := explainSpecMethod(spec)
	if e != nil {
		return requestExplanation{}, e
	}
	path, e := explainSpecPath(spec)
	if e != nil {
		return requestExplanation{}, e
	}
	ip, e := explainSpecClient(spec)
	if e != nil {
		return requestExplanation{}, e
	}
	host, e := explainSpecHost(spec)
	if e != nil {
		return requestExplanation{}, e
	}
	route, host, e := explainRoute(snapshot, spec.SiteID, host)
	if e != nil {
		return requestExplanation{}, e
	}
	if route == nil {
		return evaluateRequestDecision(ctx, requestEvaluation{snapshot: snapshot, app: a, route: nil, host: host})
	}
	req, e := buildExplanationRequest(ctx, spec, host, path, ip)
	if e != nil {
		return requestExplanation{}, e
	}
	facts := newRequestFacts(req)
	facts.facts[factKey("client_ip", "")] = Fact{State: "present", Values: []string{ip.String()}}
	ev := requestEvaluation{
		snapshot: snapshot, app: a, mode: stateUnknown, route: route, host: host,
		method: method, path: req.URL.Path, pathKnown: true, clientIP: ip, identity: spec.Identity,
		request: req, botRequest: req, facts: facts.get,
	}
	return evaluateRequestDecision(ctx, ev)
}

func validateExplainSpec(spec explainRequestSpec) error {
	if spec.SiteID < 0 {
		return invalid("site_id must be positive")
	}
	if len(spec.Body) > maxInspectionBytes || len(spec.Headers) > 32 {
		return invalid("bound the request body to 64 KiB and headers to 32")
	}
	if spec.Identity != nil && !boundedApplicationIdentity(*spec.Identity) {
		return invalid("invalid synthetic identity")
	}
	return nil
}

func explainSpecMethod(spec explainRequestSpec) (string, error) {
	method := spec.Method
	if method == "" {
		method = http.MethodGet
	}
	if !methodName.MatchString(method) {
		return "", invalid("method must be an uppercase HTTP method name of 1–24 letters")
	}
	return method, nil
}

func explainSpecPath(spec explainRequestSpec) (string, error) {
	path := spec.Path
	if path == "" {
		path = "/"
	}
	if len(path) > 2048 {
		return "", invalid("path must be at most 2048 bytes")
	}
	parsed, e := url.ParseRequestURI(path)
	if e != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(path, "/") {
		return "", invalid("provide a relative request path")
	}
	return path, nil
}

func explainSpecClient(spec explainRequestSpec) (netip.Addr, error) {
	clientIP := spec.ClientIP
	if clientIP == "" {
		clientIP = "198.51.100.1"
	}
	ip, e := netip.ParseAddr(clientIP)
	if e != nil {
		return netip.Addr{}, invalid("invalid client IP")
	}
	return ip, nil
}

func explainSpecHost(spec explainRequestSpec) (string, error) {
	host := requestHost(spec.Host)
	if host != "" && (len(host) > 253 || strings.ContainsAny(host, "/\\@?#\r\n\x00 ")) {
		return "", invalid("invalid host")
	}
	return host, nil
}

// explainRoute resolves the application and hostname a synthetic explanation
// targets. A site_id names an application directly; host selects the routed
// application. An unrouted target yields a nil route and the unroutable answer.
func explainRoute(snapshot *snapshot, siteID int64, host string) (*route, string, error) {
	if siteID > 0 {
		return explainRouteForSite(snapshot, siteID, host)
	}
	if host == "" {
		return nil, "", invalid("provide host or site_id")
	}
	return snapshot.routes[host], host, nil
}

func explainRouteForSite(snapshot *snapshot, siteID int64, host string) (*route, string, error) {
	if host != "" {
		r := snapshot.routes[host]
		if r == nil || r.site.ID != siteID {
			return nil, "", invalid("host does not belong to site_id")
		}
		return r, host, nil
	}
	var found *route
	foundHost := ""
	for candidate, r := range snapshot.routes {
		if r.site.ID == siteID && (found == nil || candidate < foundHost) {
			found, foundHost = r, candidate
		}
	}
	return found, foundHost, nil
}

func buildExplanationRequest(ctx context.Context, spec explainRequestSpec, host, path string, ip netip.Addr) (*http.Request, error) {
	req, e := http.NewRequestWithContext(ctx, spec.Method, "https://"+host+path, strings.NewReader(spec.Body))
	if e != nil {
		return nil, invalid("invalid request")
	}
	req.Host = host
	for key, value := range spec.Headers {
		if len(key) > 128 || len(value) > 4096 {
			return nil, invalid("request header too large")
		}
		req.Header.Set(key, value)
	}
	req.RemoteAddr = net.JoinHostPort(ip.String(), "0")
	return req, nil
}

func (a *App) explainRecordedRequest(ctx context.Context, snapshot *snapshot, id int64) (requestExplanation, error) {
	var siteID int64
	var host, method, pathClass, peer string
	var blocked, identityUnreliable bool
	var managedRaw, evidenceData []byte
	e := a.db.QueryRow(ctx, `SELECT l.site_id,coalesce(l.host,''),coalesce(l.method,''),l.path_class,coalesce(l.peer,''),l.blocked,coalesce(l.network_access->>'identity_unreliable','false')='true',l.managed_signatures,CASE WHEN e.expires_at>now() AND e.at>now()-`+evidenceRetentionWindowSQL+` THEN e.data END FROM access_logs l LEFT JOIN traffic_evidence e ON e.id=l.event_id AND e.site_id=l.site_id WHERE l.id=$1`, id).Scan(&siteID, &host, &method, &pathClass, &peer, &blocked, &identityUnreliable, &managedRaw, &evidenceData)
	if errors.Is(e, pgx.ErrNoRows) {
		return requestExplanation{}, apiError{404, "request log not found"}
	}
	if e != nil {
		return requestExplanation{}, e
	}
	if method == "" {
		method = http.MethodGet
	}
	ip, e := netip.ParseAddr(peer)
	if e != nil {
		return requestExplanation{}, invalid("recorded request client address is unavailable")
	}
	route, host := recordedRoute(snapshot, siteID, requestHost(host))
	evidence := parseRecordedEvidence(evidenceData)
	path, pathKnown := recordedPath(evidence)
	botReq := recordedBotRequest(ctx, route, host, method, evidence)
	ev := requestEvaluation{
		snapshot: snapshot, app: a, mode: stateUnknown, route: route, host: host,
		method: method, path: path, pathKnown: pathKnown, clientIP: ip,
		identityUnreliable: identityUnreliable,
		botRequest:         botReq, facts: recordedFacts(method, peer, evidence), recorded: true, recordedID: id,
	}
	explanation, e := evaluateRequestDecision(ctx, ev)
	if e != nil {
		return requestExplanation{}, e
	}
	if blocked {
		explanation.SuggestedException = recordedSuggestion(managedRaw, path, pathClass)
	} else {
		explanation.SuggestedException = watchedSuggestion(managedRaw, path, pathClass)
	}
	return explanation, nil
}

func parseRecordedEvidence(data []byte) TrafficEvidence {
	if len(data) == 0 {
		return TrafficEvidence{}
	}
	var evidence TrafficEvidence
	if e := json.Unmarshal(data, &evidence); e != nil {
		return TrafficEvidence{}
	}
	if evidence.SchemaVersion != 1 {
		return TrafficEvidence{}
	}
	return evidence
}

func recordedRoute(snapshot *snapshot, siteID int64, host string) (*route, string) {
	if host != "" {
		if r := snapshot.routes[host]; r != nil {
			return r, host
		}
	}
	foundHost := ""
	var found *route
	for candidate, r := range snapshot.routes {
		if r.site.ID == siteID && (found == nil || candidate < foundHost) {
			found, foundHost = r, candidate
		}
	}
	if found != nil {
		return found, foundHost
	}
	return nil, host
}

func recordedFacts(method, peer string, evidence TrafficEvidence) func(string, string) Fact {
	return func(field, key string) Fact {
		if field == "method" && method != "" {
			return Fact{State: "present", Values: []string{method}}
		}
		if field == "client_ip" && peer != "" {
			return Fact{State: "present", Values: []string{peer}}
		}
		if evidence.SchemaVersion == 1 {
			return evidenceFact(evidence, field, key)
		}
		return Fact{State: "unavailable"}
	}
}

// recordedPath returns the request path the captured evidence retained. A
// path fact the capture marked rewritten had a NUL byte stripped or an
// invalid UTF-8 byte replaced before storage, so it names a path the request
// never spelled and the path counts as unknown: the row's recorded path class
// is then the only source a suggestion may derive a prefix from.
func recordedPath(evidence TrafficEvidence) (string, bool) {
	if evidence.SchemaVersion != 1 {
		return "", false
	}
	fact := evidenceFact(evidence, "path", "")
	if fact.State != "present" || len(fact.Values) == 0 {
		return "", false
	}
	return fact.Values[0], true
}

// recordedBotRequest rebuilds only the header view the bot heuristics read,
// and only when the captured evidence holds the keys those heuristics need;
// a missing key means unknown rather than an absent header.
func recordedBotRequest(ctx context.Context, route *route, host, method string, evidence TrafficEvidence) *http.Request {
	if evidence.SchemaVersion != 1 || !recordedBotHeadersPresent(route, evidence) {
		return nil
	}
	path, pathKnown := recordedPath(evidence)
	if !pathKnown {
		path = "/"
	}
	req, e := http.NewRequestWithContext(ctx, method, "https://"+host+path, nil)
	if e != nil {
		return nil
	}
	req.Host = host
	applyRecordedHeaders(req, evidence)
	return req
}

func recordedBotHeadersPresent(route *route, evidence TrafficEvidence) bool {
	if !recordedHeaderKeyPresent(evidence, "user-agent") {
		return false
	}
	if route != nil && route.site.machineEndpoint() {
		return true
	}
	return recordedHeaderKeyPresent(evidence, "accept") && recordedHeaderKeyPresent(evidence, "accept-language")
}

func recordedHeaderKeyPresent(evidence TrafficEvidence, key string) bool {
	_, ok := evidence.Facts[factKey("header", key)]
	return ok
}

func applyRecordedHeaders(req *http.Request, evidence TrafficEvidence) {
	for id, fact := range evidence.Facts {
		field, key, found := strings.Cut(id, ":")
		if !found || field != "header" || fact.State != "present" || len(fact.Values) == 0 {
			continue
		}
		req.Header.Set(key, fact.Values[0])
	}
}
