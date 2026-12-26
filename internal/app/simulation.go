package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// defaultSimulationTimeout bounds one live rule simulation. The product limit
// is ten seconds; a test fixture that needs more raises the app's field and
// nothing else changes it.
const defaultSimulationTimeout = 10 * time.Second

// simulationDeadline is the limit one simulation runs under.
func (a *App) simulationDeadline() time.Duration {
	if a.simulationTimeout <= 0 {
		return defaultSimulationTimeout
	}
	return a.simulationTimeout
}

type simulationTransactionKey struct{}
type simulationResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body"`
}
type simulationPayload struct {
	Identity *applicationIdentity `json:"identity,omitempty"`
	Host     string               `json:"host"`
	Method   string               `json:"method"`
	Path     string               `json:"path"`
	ClientIP string               `json:"client_ip"`
	Headers  map[string]string    `json:"headers,omitempty"`
	Body     string               `json:"body,omitempty"`
	Response *simulationResponse  `json:"response,omitempty"`
	Expected string               `json:"expected,omitempty"`
}
type simulationInput struct {
	Method          string                `json:"method"`
	Path            string                `json:"path"`
	Input           json.RawMessage       `json:"input"`
	LookbackMinutes int                   `json:"lookback_minutes,omitempty"`
	MaxEvents       int                   `json:"max_events,omitempty"`
	TestPayloads    simulationPayloadList `json:"test_payloads,omitempty"`
}

// simulationPayloadList decodes each test payload on its own so a decode
// failure names the payload's index alongside the offending field (#267).
type simulationPayloadList []simulationPayload

func (l *simulationPayloadList) UnmarshalJSON(data []byte) error {
	var items []json.RawMessage
	if e := json.Unmarshal(data, &items); e != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(e, &typeErr) {
			return &simulationFieldError{msg: fmt.Sprintf("field \"test_payloads\" has the wrong type: expected %s, got %s", jsonTypeName(typeErr.Type), typeErr.Value)}
		}
		return &simulationFieldError{msg: decodeFailure(e)}
	}
	if items == nil {
		return nil
	}
	*l = make(simulationPayloadList, 0, len(items))
	for i, item := range items {
		var payload simulationPayload
		d := json.NewDecoder(bytes.NewReader(item))
		d.DisallowUnknownFields()
		if e := d.Decode(&payload); e != nil {
			var typeErr *json.UnmarshalTypeError
			if errors.As(e, &typeErr) && typeErr.Field == "" {
				return &simulationFieldError{msg: fmt.Sprintf("test_payloads[%d] must be an object", i)}
			}
			return &simulationFieldError{msg: fmt.Sprintf("%s in test_payloads[%d]", decodeFailure(e), i)}
		}
		*l = append(*l, payload)
	}
	return nil
}

// simulationFieldError is a decode failure whose message already names the
// offending field, so the tool reports it verbatim instead of running
// decodeFailure over it a second time (#267).
type simulationFieldError struct{ msg string }

func (e *simulationFieldError) Error() string { return e.msg }

// simulationInputFailure renders one simulate_rule_impact decode failure
// with the management API's vocabulary (#129); payload failures keep their
// field-and-index naming.
func simulationInputFailure(e error) string {
	var fieldErr *simulationFieldError
	if errors.As(e, &fieldErr) {
		return fieldErr.msg
	}
	return decodeFailure(e)
}

type simulationSummary struct {
	ID                string                    `json:"simulation_id,omitempty"`
	Version           int64                     `json:"config_version"`
	Expires           time.Time                 `json:"expires_at,omitempty"`
	Eligible          bool                      `json:"eligible_for_enforcement"`
	Sampled           int                       `json:"sampled_requests"`
	Truncated         bool                      `json:"sample_truncated"`
	PreviouslyAllowed int                       `json:"previously_allowed"`
	NewlyBlocked      int                       `json:"newly_blocked"`
	NewlyUnblocked    int                       `json:"newly_unblocked"`
	Unknown           int                       `json:"unknown"`
	Harness           []simulationHarnessResult `json:"test_results"`
	// ComposedScopes reports every stacked client scope in the candidate
	// snapshot: which policies compose it, in composition order. Assignment
	// changes ride the same simulate-and-save surface as every other policy
	// mutation, so agents see the stacking a candidate produces.
	ComposedScopes []simulationComposition `json:"composed_scopes,omitempty"`
	Warnings       []string                `json:"warnings"`
}
type simulationComposition struct {
	Site        int64                   `json:"site_id"`
	SourceCIDRs []string                `json:"source_cidrs"`
	Policies    []composedPolicySummary `json:"policies"`
}
type composedPolicySummary struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Priority int    `json:"priority"`
}
type simulationHarnessResult struct {
	Evaluable bool    `json:"evaluable"`
	Index     int     `json:"index"`
	Outcome   string  `json:"outcome"`
	Passed    bool    `json:"passed"`
	RuleIDs   []int64 `json:"rule_ids,omitempty"`
}

func requiresRuleSimulation(pattern string) bool {
	method, path, _ := strings.Cut(pattern, " ")
	if method == "GET" {
		return false
	}
	if pattern == "PUT /api/application-access/{id}" {
		return true
	}
	if pattern == "PUT /api/application-declarations/{id}" {
		return true
	}
	if strings.HasPrefix(path, "/api/policies") || strings.HasPrefix(path, "/api/sites") || strings.HasPrefix(path, "/api/protection-settings") || pattern == "PUT /api/rate-state" {
		return true
	}
	if strings.HasPrefix(path, "/api/rules/") && path != "/api/rules/replay" {
		return true
	}
	if (method == "PUT" || method == "DELETE") && (strings.HasPrefix(path, "/api/address-objects/") || strings.HasPrefix(path, "/api/address-groups/")) {
		return true
	}
	return strings.HasPrefix(path, "/api/rule-feeds/") && strings.HasSuffix(path, "/import")
}
func simulationCandidateHash(method, path string, payload json.RawMessage) (string, error) {
	u, e := url.Parse(path)
	if e != nil || !strings.HasPrefix(path, "/api/") || u.IsAbs() || u.Host != "" || u.Fragment != "" || u.User != nil || strings.Contains(path, "\\") || len(path) > 2048 {
		return "", invalid("invalid simulation path")
	}
	var data map[string]any
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	if e = decoder.Decode(&data); e != nil || data == nil {
		return "", invalid("provide a candidate input object")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return "", invalid("provide one candidate input object")
	}
	canonical, e := json.Marshal(data)
	if e != nil {
		return "", e
	}
	return hash(method + "\n" + u.EscapedPath() + "?" + u.Query().Encode() + "\n" + string(canonical)), nil
}

// receiptIdentifier exposes only the first 12 hex characters of the receipt
// hash, so audit rows can join a live mutation back to the simulation that
// authorized it without ever carrying the bearer token or its full hash.
func receiptIdentifier(simulationID string) string { return hash(simulationID)[:12] }

// simulationAuditResource composes the agent.simulation_run audit record:
// the route template (or a bounded operation label when the route never
// resolved), the receipt identifier — "none" when no receipt was issued — and
// the aggregate results. It never contains request payloads, traffic facts or
// the usable receipt token.
func simulationAuditResource(label, receiptID string, s simulationSummary, errCode string) string {
	if label == "" {
		label = "unresolved"
	}
	if receiptID == "" {
		receiptID = "none"
	}
	passed, failed := 0, 0
	for _, t := range s.Harness {
		if t.Passed {
			passed++
		} else {
			failed++
		}
	}
	resource := fmt.Sprintf("%s receipt=%s eligible_for_enforcement=%t newly_blocked=%d newly_unblocked=%d unknown=%d tests_passed=%d tests_failed=%d", label, receiptID, s.Eligible, s.NewlyBlocked, s.NewlyUnblocked, s.Unknown, passed, failed)
	if errCode != "" {
		resource += " error=" + errCode
	}
	return resource
}
func (a *App) consumeSimulation(ctx context.Context, tx pgx.Tx, invocation agentInvocation) error {
	stale := apiError{428, "simulation is stale, expired, used or does not match this key and operation; simulate again"}
	if invocation.SimulationID == "" || len(invocation.SimulationID) > 128 || invocation.CandidateHash == "" {
		return apiError{428, "run simulate_rule_impact on this exact operation first and provide simulation_id"}
	}
	var dependencyJSON []byte
	var digest string
	e := tx.QueryRow(ctx, "SELECT dependency, dependency_digest FROM mcp_simulations WHERE token_hash=$1 AND agent_id=$2 AND candidate_hash=$3 AND expires_at>now() AND NOT used FOR UPDATE", hash(invocation.SimulationID), invocation.Principal.ID, invocation.CandidateHash).Scan(&dependencyJSON, &digest)
	if errors.Is(e, pgx.ErrNoRows) {
		return stale
	}
	if e != nil {
		return e
	}
	// A receipt written before dependency tracking has no digest to prove the
	// simulation's configuration unchanged; in doubt it is refused.
	if digest == "" || len(dependencyJSON) == 0 {
		return stale
	}
	var dependency simulationReceiptDependency
	if e = json.Unmarshal(dependencyJSON, &dependency); e != nil {
		return stale
	}
	current, e := loadSimulationConfigState(ctx, tx)
	if e != nil {
		return e
	}
	_, hostSites, e := loadEnabledSiteHosts(ctx, tx)
	if e != nil {
		return e
	}
	currentDigest, e := simulationDependencyDigest(current, dependency, hostSites)
	if e != nil {
		return e
	}
	if currentDigest != digest {
		return stale
	}
	tag, e := tx.Exec(ctx, "UPDATE mcp_simulations SET used=true WHERE token_hash=$1 AND NOT used", hash(invocation.SimulationID))
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return stale
	}
	return nil
}
func (a *App) addAgentSimulation(server *mcp.Server, principal agentPrincipal, mux *http.ServeMux) {
	schema := map[string]any{"type": "object", "properties": map[string]any{"method": map[string]any{"type": "string", "enum": []string{"POST", "PUT", "DELETE"}}, "path": map[string]any{"type": "string", "maxLength": 2048}, "input": map[string]any{"type": "object"}, "lookback_minutes": map[string]any{"type": "integer", "minimum": 1, "maximum": 1440}, "max_events": map[string]any{"type": "integer", "minimum": 1, "maximum": 500}, "test_payloads": map[string]any{"type": "array", "maxItems": 20, "items": simulationTestPayloadSchema()}}, "required": []string{"method", "path", "input"}, "additionalProperties": false}
	server.AddTool(&mcp.Tool{Name: "simulate_rule_impact", Description: "Validate an exact proposed live protection mutation in a rolled-back transaction, compile its prospective configuration, and test recent access metadata/authorized retained facts plus optional synthetic requests. Never sends requests upstream. Allowed does not mean legitimate; uncaptured data yields unknown. Successful meaningful simulation issues a 2-minute, single-use simulation_id bound to this key, candidate and the configuration the simulated result depends on. Provide it to the live mutation. Expected test assertions must pass.", InputSchema: schema, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		current, ok := ctx.Value(agentContextKey{}).(agentPrincipal)
		if !ok || current.ID != principal.ID {
			return agentError("permission denied"), nil
		}
		var input simulationInput
		d := json.NewDecoder(bytes.NewReader(req.Params.Arguments))
		d.DisallowUnknownFields()
		if e := d.Decode(&input); e != nil {
			return agentError("invalid simulation input: " + simulationInputFailure(e)), nil
		}
		summary, e := a.simulateRuleImpact(ctx, current, mux, input)
		if e != nil {
			var api apiError
			if errors.As(e, &api) {
				return agentError(api.message), nil
			}
			return agentError("simulation unavailable; no live changes were applied"), nil
		}
		raw, _ := json.Marshal(summary)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}, nil
	})
}
func (a *App) simulateRuleImpact(parent context.Context, principal agentPrincipal, mux *http.ServeMux, input simulationInput) (result simulationSummary, err error) {
	result = simulationSummary{Harness: []simulationHarnessResult{}, Warnings: []string{"Recorded allowed requests are not verified legitimate traffic. Uncaptured/redacted facts remain unknown.", "Rate state, live connection counts, streaming duration/idle limits, browser clearance, upstream behavior and uncaptured CRS payloads cannot be reconstructed from access metadata."}}
	if input.LookbackMinutes == 0 {
		input.LookbackMinutes = 60
	}
	if input.MaxEvents == 0 {
		input.MaxEvents = 200
	}
	// Every run — eligible, assertion-failed or errored — leaves an
	// agent.simulation_run audit row owned by the agent key, recording the
	// route template, a receipt hash prefix (never the usable token) and the
	// aggregate results. A row that cannot be written refuses the run's
	// outcome: no receipt is ever issued without its audit trail.
	issued := false
	pattern := ""
	defer func() {
		if !issued {
			code := ""
			if err != nil {
				code = "internal"
				var api apiError
				if errors.As(err, &api) {
					code = strconv.Itoa(api.status)
				}
			}
			label := pattern
			if label == "" {
				switch input.Method {
				case "POST", "PUT", "DELETE":
					label = input.Method
				default:
					label = "unresolved"
				}
			}
			if _, e := a.db.Exec(parent, "INSERT INTO audit_events(actor,action,resource) VALUES($1,'agent.simulation_run',$2)", fmt.Sprintf("agent-key:%d", principal.ID), simulationAuditResource(label, "", result, code)); e != nil {
				err = apiError{503, "audit store unavailable"}
			}
		}
	}()
	if input.LookbackMinutes < 1 || input.LookbackMinutes > 1440 || input.MaxEvents < 1 || input.MaxEvents > 500 || len(input.TestPayloads) > 20 || len(input.Input) > 1<<20 {
		return result, invalid("use lookback 1–1440 minutes, at most 500 log rows, 20 tests and 1 MiB input")
	}
	digest, e := simulationCandidateHash(input.Method, input.Path, input.Input)
	if e != nil {
		return result, e
	}
	ctx, cancel := context.WithTimeout(parent, a.simulationDeadline())
	defer cancel()
	select {
	case a.simulationWork <- struct{}{}:
		defer func() { <-a.simulationWork }()
	default:
		return result, apiError{429, "simulation capacity busy; retry"}
	}
	request, e := http.NewRequestWithContext(ctx, input.Method, "http://internal"+input.Path, bytes.NewReader(input.Input))
	if e != nil {
		return result, invalid("invalid candidate request")
	}
	request.Header.Set("Content-Type", "application/json")
	_, pattern = mux.Handler(request)
	allowed := false
	scope := ""
	for _, operation := range agentOperations() {
		if operation.Pattern == pattern && principal.has(operation.Scope) {
			allowed = true
			scope = operation.Scope
			break
		}
	}
	if !allowed || !requiresRuleSimulation(pattern) {
		return result, invalid("select a permitted live rule, policy, host, application access, protection or existing-address mutation")
	}
	tx, e := a.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if e != nil {
		return result, e
	}
	defer tx.Rollback(ctx)
	if e = tx.QueryRow(ctx, "SELECT version FROM config_version WHERE id").Scan(&result.Version); e != nil {
		return result, e
	}
	// The stored pre-candidate configuration is the basis of the receipt's
	// dependency digest: it holds unless the configuration the simulation
	// evaluated changes. The candidate is applied inside this transaction
	// afterwards, so read the pre-candidate rows first.
	before, e := loadSimulationConfigState(ctx, tx)
	if e != nil {
		return result, e
	}
	originalSites, originalHostSites, e := loadEnabledSiteHosts(ctx, tx)
	if e != nil {
		return result, e
	}
	evaluated := map[int64]bool{}
	invocation := agentInvocation{Principal: principal, Pattern: pattern, Scope: scope, CandidateHash: digest}
	simulated := context.WithValue(ctx, simulationTransactionKey{}, tx)
	request = request.WithContext(context.WithValue(simulated, agentInvocationKey{}, invocation))
	output := &agentOutput{header: http.Header{}, status: 200}
	mux.ServeHTTP(output, request)
	if output.status >= 400 {
		return result, invalid("candidate validation failed: " + output.String())
	}
	candidate, e := a.buildSnapshot(ctx, tx, result.Version+1)
	if e != nil {
		return result, e
	}
	// Report the stacked scopes the candidate compiles (union-at-merge), so
	// agents see exactly which policies compose each client scope. A key
	// with an application scope sees its own applications only.
	siteIDs := make([]int64, 0, len(candidate.policyBindings))
	for site := range candidate.policyBindings {
		if principal.ApplicationScope != nil && !scopeCovers(principal.ApplicationScope, []int64{site}) {
			continue
		}
		siteIDs = append(siteIDs, site)
	}
	sort.Slice(siteIDs, func(i, j int) bool { return siteIDs[i] < siteIDs[j] })
	result.ComposedScopes = []simulationComposition{}
	for _, site := range siteIDs {
		for _, binding := range candidate.policyBindings[site] {
			if len(binding.Contributors) < 2 {
				continue
			}
			cidrs := make([]string, 0, len(binding.CIDRs))
			for _, prefix := range binding.CIDRs {
				cidrs = append(cidrs, prefix.String())
			}
			scope := simulationComposition{Site: site, SourceCIDRs: cidrs, Policies: []composedPolicySummary{}}
			for _, contributor := range binding.Contributors {
				scope.Policies = append(scope.Policies, composedPolicySummary{ID: contributor.ID, Name: contributor.Name, Priority: contributor.Priority})
			}
			result.ComposedScopes = append(result.ComposedScopes, scope)
		}
	}
	// A key with an application scope samples its own applications only:
	// the counts and verdicts the receipt rests on never cover another
	// application's traffic.
	logQuery := `SELECT l.id,l.site_id,l.method,l.peer,l.country,l.blocked,CASE WHEN $3 THEN coalesce(t.data,'{}'::jsonb) ELSE '{}'::jsonb END FROM access_logs l LEFT JOIN traffic_evidence t ON t.id=l.event_id AND t.expires_at>now() AND t.at>now()-` + evidenceRetentionWindowSQL + ` WHERE l.at>now()-$1::integer*interval '1 minute'`
	logArgs := []any{input.LookbackMinutes, input.MaxEvents + 1, principal.has("evidence")}
	if principal.ApplicationScope != nil {
		logQuery += " AND l.site_id=ANY($4)"
		logArgs = append(logArgs, principal.ApplicationScope)
	}
	logQuery += " ORDER BY l.id DESC LIMIT $2"
	rows, e := tx.Query(ctx, logQuery, logArgs...)
	if e != nil {
		return result, e
	}
	known := 0
	for rows.Next() {
		if e = ctx.Err(); e != nil {
			rows.Close()
			return result, e
		}
		var id, site int64
		var method, peer, country string
		var blocked bool
		var raw []byte
		if e = rows.Scan(&id, &site, &method, &peer, &country, &blocked, &raw); e != nil {
			rows.Close()
			return result, e
		}
		if result.Sampled == input.MaxEvents {
			result.Truncated = true
			break
		}
		result.Sampled++
		evaluated[site] = true
		if !blocked {
			result.PreviouslyAllowed++
		}
		var evidence TrafficEvidence
		_ = json.Unmarshal(raw, &evidence)
		get := func(field, key string) Fact {
			if field == "method" {
				return Fact{State: "present", Values: []string{method}}
			}
			if field == "client_ip" {
				return Fact{State: "present", Values: []string{peer}}
			}
			if evidence.SchemaVersion == 1 {
				return evidenceFact(evidence, field, key)
			}
			return Fact{State: "unknown"}
		}
		outcome, _ := simulationMetadata(candidate, site, peer, country, get)
		if outcome == "unroutable" && !originalSites[site] {
			outcome = "unknown"
		}
		if outcome == "unknown" {
			result.Unknown++
		} else {
			known++
			if !blocked && (outcome == "block" || outcome == "unroutable") {
				result.NewlyBlocked++
			}
			if blocked && outcome == "allow" {
				result.NewlyUnblocked++
			}
		}
	}
	if e = rows.Err(); e != nil {
		rows.Close()
		return result, e
	}
	rows.Close()
	allPassed := true
	harnessApp := &App{managedSlots: make(chan struct{}, 8)}
	for i, payload := range input.TestPayloads {
		if e = ctx.Err(); e != nil {
			return result, e
		}
		site, knownHost := payloadHostSite(candidate, originalHostSites, requestHost(payload.Host))
		if knownHost {
			evaluated[site] = true
		}
		if knownHost && principal.ApplicationScope != nil && !scopeCovers(principal.ApplicationScope, []int64{site}) {
			// A key with an application scope evaluates test payloads
			// against its own applications only: a payload naming
			// another application's host is not evaluated and cannot
			// contribute to the receipt.
			result.Harness = append(result.Harness, simulationHarnessResult{Index: i, Outcome: "unknown"})
			continue
		}
		outcome, ids, e := simulatePayload(ctx, harnessApp, candidate, payload)
		if e != nil {
			return result, e
		}
		if payload.Expected != "" && payload.Expected != "allow" && payload.Expected != "block" && payload.Expected != "challenge" && payload.Expected != "unroutable" {
			return result, invalid("test expected must be allow, block, challenge or unroutable")
		}
		evaluable := outcome != "unknown" && knownHost
		pass := evaluable && (payload.Expected == "" || payload.Expected == outcome)
		allPassed = allPassed && pass
		result.Harness = append(result.Harness, simulationHarnessResult{Index: i, Outcome: outcome, Passed: pass, RuleIDs: ids, Evaluable: evaluable})
		if evaluable {
			known++
		}
	}
	// The receipt depends on the configuration the simulation evaluated: the
	// applications whose traffic or test payloads it evaluated, plus those
	// the candidate changes. The digest is taken from the pre-candidate
	// state while this transaction still holds it.
	result.Eligible = known > 0 && allPassed
	var dependency simulationReceiptDependency
	dependencyDigest := ""
	if result.Eligible {
		after, e := loadSimulationConfigState(ctx, tx)
		if e != nil {
			return result, e
		}
		affected, e := simulationChangedSites(before, after)
		if e != nil {
			return result, e
		}
		relevant := map[int64]bool{}
		for site := range evaluated {
			relevant[site] = true
		}
		for _, site := range affected {
			relevant[site] = true
		}
		dependency, e = simulationReceiptReferences(before, after, sortedSiteIDs(relevant))
		if e != nil {
			return result, e
		}
		if dependencyDigest, e = simulationDependencyDigest(before, dependency, originalHostSites); e != nil {
			return result, e
		}
	}
	// Roll back every candidate configuration and audit write before persisting
	// only the opaque receipt and aggregate summary. No active pointer is swapped.
	if e = tx.Rollback(ctx); e != nil {
		return result, e
	}
	if !result.Eligible {
		result.Warnings = append(result.Warnings, "No receipt issued: provide evaluable traffic/test payloads and resolve failed expected outcomes.")
		return result, nil
	}
	result.ID = token()
	result.Expires = time.Now().Add(2 * time.Minute)
	saved := result
	saved.ID = "" // Store only the receipt hash, never its bearer value.
	summary, _ := json.Marshal(saved)
	receiptTx, e := a.db.Begin(ctx)
	if e != nil {
		return result, e
	}
	defer receiptTx.Rollback(ctx)
	// Serialize each principal's quota across replicas. No config lock is held
	// while the offline harness runs.
	var active bool
	if e = receiptTx.QueryRow(ctx, "SELECT revoked_at IS NULL AND expires_at>now() FROM agent_keys WHERE id=$1 FOR UPDATE", principal.ID).Scan(&active); e != nil {
		return result, e
	}
	if !active {
		return result, apiError{403, "agent key is no longer active"}
	}
	if _, e = receiptTx.Exec(ctx, "DELETE FROM mcp_simulations WHERE expires_at<=now()"); e != nil {
		return result, e
	}
	dependencyJSON, e := json.Marshal(dependency)
	if e != nil {
		return result, e
	}
	tag, e := receiptTx.Exec(ctx, `INSERT INTO mcp_simulations(token_hash,agent_id,candidate_hash,config_version,expires_at,summary,dependency,dependency_digest) SELECT $1,$2,$3,$4,$5,$6,$7,$8 WHERE (SELECT version FROM config_version WHERE id)=$4 AND (SELECT count(*) FROM mcp_simulations WHERE agent_id=$2)<100`, hash(result.ID), principal.ID, digest, result.Version, result.Expires, summary, dependencyJSON, dependencyDigest)
	if e != nil {
		return result, e
	}
	if tag.RowsAffected() != 1 {
		return result, apiError{409, "configuration changed or simulation quota reached; simulate again later"}
	}
	// The receipt and its audit row commit atomically: a failed audit write
	// refuses the receipt.
	if _, e = receiptTx.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,'agent.simulation_run',$2)", fmt.Sprintf("agent-key:%d", principal.ID), simulationAuditResource(pattern, receiptIdentifier(result.ID), result, "")); e != nil {
		return result, e
	}
	if e = receiptTx.Commit(ctx); e != nil {
		return result, e
	}
	issued = true
	return result, nil
}

// payloadHostSite resolves the application a test payload's host names in
// the candidate snapshot, falling back to the pre-candidate host map for
// hosts whose application the candidate no longer routes.
func payloadHostSite(candidate *snapshot, original map[string]int64, host string) (int64, bool) {
	if route := candidate.routes[host]; route != nil {
		return route.site.ID, true
	}
	site, ok := original[host]
	return site, ok
}

func simulationMetadata(snapshot *snapshot, site int64, peer, country string, get func(string, string) Fact) (string, []int64) {
	var route *route
	for _, r := range snapshot.routes {
		if r.site.ID == site {
			route = r
			break
		}
	}
	if route == nil {
		return "unroutable", nil
	}
	if route.site.AccessRequired {
		// Identity claims are intentionally absent from retained traffic.
		return "unknown", nil
	}
	ip, e := netip.ParseAddr(peer)
	if e != nil {
		return "unknown", nil
	}
	policy := snapshot.protection[site]
	rules := snapshot.rules[site]
	selected := selectPolicy(snapshot.policyBindings[site], ip, true)
	if selected != nil {
		policy = selected.Protection
		rules = selected.Rules
	}
	if policy != nil {
		network := policy.network.evaluate(ip, true, func() string { return country })
		if network.Blocked {
			return "block", nil
		}
		if network.BypassWAF {
			return "allow", nil
		}
	}
	unknown := false
	ids := []int64{}
	for _, rule := range rules {
		if rule.PolicyID == 0 && !time.Now().Before(rule.Expires) {
			continue
		}
		match := rule.evaluate(get)
		if match == "unknown" {
			unknown = true
		}
		if match == "matched" {
			ids = append(ids, rule.ID)
			// Deception actions answer at the gateway — the simulated
			// client never reaches the real application — so they carry
			// the block verdict like a plain blocking rule.
			if rule.Spec.Action == "block" || deceptionAction(rule.Spec.Action) {
				return "block", ids
			}
		}
	}
	if selected != nil && selected.ManagedKey != "" {
		unknown = true
	}
	if policy != nil && (policy.Mode == "block" || policy.BotMode == "block") {
		unknown = true
	}
	if unknown {
		return "unknown", ids
	}
	return "allow", ids
}
func simulatePayload(ctx context.Context, app *App, snapshot *snapshot, payload simulationPayload) (string, []int64, error) {
	if payload.Method == "" {
		payload.Method = "GET"
	}
	if payload.Path == "" {
		payload.Path = "/"
	}
	if payload.ClientIP == "" {
		payload.ClientIP = "198.51.100.1"
	}
	if len(payload.Body) > maxInspectionBytes || len(payload.Path) > 2048 || len(payload.Headers) > 32 {
		return "", nil, invalid("bound test bodies to 64 KiB, paths to 2048 bytes and headers to 32")
	}
	parsed, e := url.ParseRequestURI(payload.Path)
	if e != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(payload.Path, "/") {
		return "", nil, invalid("provide a relative test request path")
	}
	route := snapshot.routes[requestHost(payload.Host)]
	if route == nil {
		return "unroutable", nil, nil
	}
	if payload.Identity != nil && !boundedApplicationIdentity(*payload.Identity) {
		return "", nil, invalid("invalid synthetic identity")
	}
	if access := snapshot.applicationAccess[route.site.ID]; access.Settings.Enabled {
		if !access.ProviderEnabled || payload.Identity == nil || !identityAllowed(access.Settings, *payload.Identity, access.ProviderType) {
			return "block", nil, nil
		}
	}
	ip, e := netip.ParseAddr(payload.ClientIP)
	if e != nil {
		return "", nil, invalid("invalid test client IP")
	}
	request, e := http.NewRequestWithContext(ctx, payload.Method, "https://"+payload.Host+payload.Path, strings.NewReader(payload.Body))
	if e != nil {
		return "", nil, invalid("invalid test request")
	}
	for k, v := range payload.Headers {
		if len(k) > 128 || len(v) > 4096 {
			return "", nil, invalid("test header too large")
		}
		request.Header.Set(k, v)
	}
	defer func() {
		if request.Body != nil {
			request.Body.Close()
		}
	}()
	site := route.site.ID
	policy := snapshot.protection[site]
	rules := snapshot.rules[site]
	var managed *managedSignatureRuntime
	var managedOptions managedSignatureOptions
	selected := selectPolicy(snapshot.policyBindings[site], ip, true)
	if selected != nil {
		policy = selected.Protection
		rules = selected.Rules
		if selected.ManagedKey != "" {
			managedOptions = selected.ManagedOptions
			// Plain assignment: := would shadow the outer managed and the
			// simulation below would silently skip managed inspection.
			managed, e = app.acquireManagedEngine(selected.ManagedSet, selected.ManagedKey, selected.ManagedOptions)
			if e != nil {
				return "", nil, e
			}
			if managed == nil {
				// The engine is compiling; the simulation answers from what
				// it can evaluate rather than skipping inspection silently.
				return "unknown", nil, nil
			}
		}
	}
	if policy != nil {
		network := policy.network.evaluate(ip, true, func() string { return countryFor(snapshot.geo, ip) })
		if network.Blocked {
			return "block", nil, nil
		}
		if network.BypassWAF {
			return "allow", nil, nil
		}
	}
	_, blocked, _ := app.protectResolved(policy, site, request, ip, time.Now(), true)
	if blocked {
		return "block", nil, nil
	}
	facts := newRequestFacts(request)
	facts.facts[factKey("client_ip", "")] = Fact{State: "present", Values: []string{ip.String()}}
	results, blocked := evaluateRules(rules, facts, time.Now())
	ids := []int64{}
	for _, r := range results {
		if r.Result == "matched" {
			ids = append(ids, r.RuleID)
		}
	}
	if blocked {
		return "block", ids, nil
	}
	// Mirror the gateway's native method allowlist: block verdicts must match
	// what the live path rejects, independent of CRS rule 911100.
	if selected != nil && methodDisallowed(selected, payload.Method) && selected.Protection.connectionMode == "block" {
		return "block", ids, nil
	}
	if managed != nil {
		result := managedSignatureResult{}
		managedBlocked := false
		state := &managedResponseState{runtime: managed, options: managedOptions, result: &result, blocked: &managedBlocked, cancel: func() {}, app: app, site: route.site, clientIP: ip, reliable: true}
		// Simulated requests are inspected with the application's own
		// declarations (#301): the value rides the request like the live
		// path attaches it, before the response state and endpoint profile
		// stack on top of it.
		request = request.WithContext(withDeclarationWaivers(ctx, effectiveDeclarationWaivers(managedOptions, snapshot.siteDeclarations[site], payload.Path)))
		if managedOptions.ResponseMode != "off" && payload.Response != nil {
			request = request.WithContext(context.WithValue(request.Context(), managedResponseKey{}, state))
			defer state.Close()
		}
		request = request.WithContext(withEndpointProfile(request.Context(), route.site.TrafficProfile))
		result, blocked, _ = app.inspectManaged(managed, managedOptions, request, ip, true)
		if blocked {
			return "block", ids, nil
		}
		if payload.Response != nil && managedOptions.ResponseMode != "off" {
			response := payload.Response
			if len(response.Body) > maxInspectionBytes || len(response.Headers) > 32 {
				return "", nil, invalid("bound synthetic response body to 64 KiB and headers to 32")
			}
			status := response.Status
			if status == 0 {
				status = 200
			}
			if status < 200 || status > 599 {
				return "", nil, invalid("invalid synthetic response status")
			}
			headers := http.Header{}
			for k, v := range response.Headers {
				if len(k) > 128 || len(v) > 4096 {
					return "", nil, invalid("response header too large")
				}
				headers.Set(k, v)
			}
			upstream := &http.Response{StatusCode: status, Proto: "HTTP/1.1", Header: headers, Body: io.NopCloser(strings.NewReader(response.Body)), ContentLength: int64(len(response.Body)), Request: request}
			defer upstream.Body.Close()
			if e = state.inspect(upstream); e != nil {
				return "block", ids, nil
			}
			if _, e = io.Copy(io.Discard, upstream.Body); e != nil {
				return "block", ids, nil
			}
			upstream.Body.Close()
		}
	}
	if policy != nil && policy.BotChallenge.Enabled && policy.BotMode == "block" {
		score := app.botScore(policy, site, request, ip, time.Now(), route.site.TrafficProfile)
		if score.Score >= score.Threshold {
			if route.site.machineEndpoint() {
				return "block", ids, nil
			}
			return "challenge", ids, nil
		}
	}
	return "allow", ids, nil
}
