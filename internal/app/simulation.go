package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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

// maxSimulationTestPayloads bounds the synthetic tests one simulation may
// carry. Each test body is bounded separately (maxInspectionBytes), so the
// whole run stays bounded while a larger check still fits one receipt.
const maxSimulationTestPayloads = 100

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
	Name     string               `json:"name,omitempty"`
	Identity *applicationIdentity `json:"identity,omitempty"`
	Host     string               `json:"host"`
	Method   string               `json:"method"`
	Path     string               `json:"path"`
	ClientIP string               `json:"client_ip"`
	Headers  map[string]string    `json:"headers,omitempty"`
	Body     string               `json:"body,omitempty"`
	Response *simulationResponse  `json:"response,omitempty"`
	Expected string               `json:"expected,omitempty"`
	// WebsocketMessage makes this payload one client-to-server WebSocket text
	// message test against the candidate policy's WebSocket control and message
	// inspection. An empty string is still a message.
	WebsocketMessage *string `json:"websocket_message,omitempty"`
	// Scheme states the connection scheme a WebSocket handshake test models:
	// "http" or "https" (default), matching the scheme the live listener
	// derives for the same-origin origin rule.
	Scheme string `json:"scheme,omitempty"`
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

// simulationInputFields, simulationPayloadFields, simulationResponseFields
// and simulationIdentityFields are the accepted keys of the simulate_rule_impact
// input, one test payload, its response and its identity. Unknown keys are
// reported by name with the field path they should have used (#873).
var (
	simulationInputFields    = []string{"method", "path", "input", "lookback_minutes", "max_events", "test_payloads"}
	simulationPayloadFields  = []string{"name", "identity", "host", "method", "path", "client_ip", "headers", "body", "response", "expected", "websocket_message", "scheme"}
	simulationResponseFields = []string{"status", "headers", "body"}
	simulationIdentityFields = []string{"subject", "username", "email", "groups"}
)

func (l *simulationPayloadList) UnmarshalJSON(data []byte) error {
	var items []json.RawMessage
	if e := json.Unmarshal(data, &items); e != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(e, &typeErr) {
			return &simulationFieldError{
				msg:     fmt.Sprintf("field %q has the wrong type: expected %s, got %s", "test_payloads", jsonTypeName(typeErr.Type), typeErr.Value),
				problem: refusalProblem{Code: codeInvalidType, Field: "test_payloads", Received: typeErr.Value, Hint: "provide an array of test payload objects"},
			}
		}
		return &simulationFieldError{msg: decodeFailure(e), problem: decodeProblem(e)}
	}
	if items == nil {
		return nil
	}
	*l = make(simulationPayloadList, 0, len(items))
	for i, item := range items {
		payload, e := decodeSimulationPayloadItem(item, i)
		if e != nil {
			return e
		}
		*l = append(*l, payload)
	}
	return nil
}

// decodeSimulationPayloadItem decodes one test payload with its index in every
// refusal's field path.
func decodeSimulationPayloadItem(item json.RawMessage, index int) (simulationPayload, error) {
	prefix := fmt.Sprintf("test_payloads[%d]", index)
	var payload simulationPayload
	d := json.NewDecoder(bytes.NewReader(item))
	d.DisallowUnknownFields()
	if e := d.Decode(&payload); e != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(e, &typeErr) && typeErr.Field == "" {
			return payload, &simulationFieldError{
				msg:     prefix + " must be an object",
				problem: refusalProblem{Code: codeInvalidType, Field: prefix, Hint: "provide a test payload object"},
			}
		}
		if field, ok := unknownJSONField(e); ok {
			return payload, &simulationFieldError{
				msg:     fmt.Sprintf("unknown field %q in %s", field, prefix),
				problem: refusalProblem{Code: codeUnknownField, Field: prefix + "." + field, Allowed: simulationPayloadFields, Hint: "remove the unknown test payload field"},
			}
		}
		problem := decodeProblem(e)
		if typeErr != nil && typeErr.Field != "" {
			problem.Field = prefix + "." + typeErr.Field
		} else if problem.Field == "" || problem.Field == "body" {
			problem.Field = prefix
		}
		return payload, &simulationFieldError{msg: fmt.Sprintf("%s in %s", decodeFailure(e), prefix), problem: problem}
	}
	return payload, nil
}

// simulationFieldError is a decode failure whose message already names the
// offending field, so the tool reports it verbatim instead of running
// decodeFailure over it a second time (#267). Its problem is the structured
// refusal detail (#873).
type simulationFieldError struct {
	msg     string
	problem refusalProblem
}

func (e *simulationFieldError) Error() string { return e.msg }

// simulationDecodeError carries every problem one refused simulation tool
// input had, so one answer lists them all (#873).
type simulationDecodeError struct {
	detail   string
	problems []refusalProblem
}

func (e *simulationDecodeError) Error() string { return e.detail }

// simulationInputFailure renders one simulate_rule_impact decode failure
// with the management API's vocabulary (#129); payload failures keep their
// field-and-index naming.
func simulationInputFailure(e error) string {
	var fieldErr *simulationFieldError
	if errors.As(e, &fieldErr) {
		return fieldErr.msg
	}
	var decodeErr *simulationDecodeError
	if errors.As(e, &decodeErr) {
		return decodeErr.detail
	}
	var refusalErr *refusalError
	if errors.As(e, &refusalErr) {
		return strings.TrimPrefix(refusalErr.message, "invalid simulation input: ")
	}
	return decodeFailure(e)
}

// invalidSimulationInput turns a simulation tool decode failure into the
// structured refusal the tool answers with.
func invalidSimulationInput(e error) error {
	message := "invalid simulation input: " + simulationInputFailure(e)
	var decodeErr *simulationDecodeError
	if errors.As(e, &decodeErr) && len(decodeErr.problems) > 0 {
		return refused(message, decodeErr.problems...)
	}
	var fieldErr *simulationFieldError
	if errors.As(e, &fieldErr) {
		return refused(message, fieldErr.problem)
	}
	return refused(message, decodeProblem(e))
}

// decodeSimulationInput decodes the tool arguments strictly, first collecting
// every unknown field across the top level, test payloads, their responses
// and identities so one refusal reports them all (#873).
func decodeSimulationInput(raw json.RawMessage) (simulationInput, error) {
	if problems := simulationUnknownFieldProblems(raw); len(problems) > 0 {
		return simulationInput{}, &simulationDecodeError{detail: simulationUnknownDetail(problems), problems: problems}
	}
	var input simulationInput
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(&input); e != nil {
		var fieldErr *simulationFieldError
		if errors.As(e, &fieldErr) {
			return simulationInput{}, &simulationDecodeError{detail: fieldErr.msg, problems: []refusalProblem{fieldErr.problem}}
		}
		return simulationInput{}, &simulationDecodeError{detail: decodeFailure(e), problems: []refusalProblem{decodeProblem(e)}}
	}
	return input, nil
}

// simulationUnknownFieldProblems scans a raw simulate_rule_impact input for
// keys its schema does not accept, at every nesting level that is decoded
// strictly.
func simulationUnknownFieldProblems(raw json.RawMessage) []refusalProblem {
	var object map[string]json.RawMessage
	if e := json.Unmarshal(raw, &object); e != nil {
		return nil
	}
	var problems []refusalProblem
	for _, field := range unknownObjectFields(raw, stringSet(simulationInputFields)) {
		problems = append(problems, refusalProblem{Code: codeUnknownField, Field: field, Allowed: simulationInputFields, Hint: "accepted fields: " + strings.Join(simulationInputFields, ", ")})
	}
	payloads, ok := object["test_payloads"]
	if !ok {
		return problems
	}
	var items []json.RawMessage
	if e := json.Unmarshal(payloads, &items); e != nil {
		return problems
	}
	for i, item := range items {
		problems = append(problems, simulationPayloadUnknownFields(item, fmt.Sprintf("test_payloads[%d]", i))...)
	}
	return problems
}

// simulationPayloadUnknownFields reports every unknown key of one raw test
// payload, including its nested response and identity objects.
func simulationPayloadUnknownFields(item json.RawMessage, prefix string) []refusalProblem {
	var problems []refusalProblem
	for _, field := range unknownObjectFields(item, stringSet(simulationPayloadFields)) {
		problems = append(problems, refusalProblem{Code: codeUnknownField, Field: prefix + "." + field, Allowed: simulationPayloadFields, Hint: "remove the unknown test payload field"})
	}
	var object map[string]json.RawMessage
	if e := json.Unmarshal(item, &object); e != nil {
		return problems
	}
	if response, ok := object["response"]; ok {
		for _, field := range unknownObjectFields(response, stringSet(simulationResponseFields)) {
			problems = append(problems, refusalProblem{Code: codeUnknownField, Field: prefix + ".response." + field, Allowed: simulationResponseFields, Hint: "remove the unknown response field"})
		}
	}
	if identity, ok := object["identity"]; ok {
		for _, field := range unknownObjectFields(identity, stringSet(simulationIdentityFields)) {
			problems = append(problems, refusalProblem{Code: codeUnknownField, Field: prefix + ".identity." + field, Allowed: simulationIdentityFields, Hint: "remove the unknown identity field"})
		}
	}
	return problems
}

// simulationUnknownDetail renders unknown-field problems in the sentence shape
// the decode errors already used: unknown field "name" in test_payloads[0].
func simulationUnknownDetail(problems []refusalProblem) string {
	parts := make([]string, 0, len(problems))
	for _, problem := range problems {
		if i := strings.Index(problem.Field, "."); i >= 0 {
			parts = append(parts, fmt.Sprintf("unknown field %q in %s", problem.Field[i+1:], problem.Field[:i]))
			continue
		}
		parts = append(parts, fmt.Sprintf("unknown field %q", problem.Field))
	}
	return strings.Join(parts, ", ")
}

// simulationLimitProblems lists every broken simulation input limit, so one
// refusal names each offending field, the value received and its bound (#873).
func simulationLimitProblems(input simulationInput) []refusalProblem {
	problems := []refusalProblem{}
	if input.LookbackMinutes < 1 || input.LookbackMinutes > 1440 {
		problems = append(problems, refusalProblem{Code: codeOutOfRange, Field: "lookback_minutes", Received: input.LookbackMinutes, Limit: rangeLimit(1, 1440), Hint: "set lookback_minutes between 1 and 1440"})
	}
	if input.MaxEvents < 1 || input.MaxEvents > 500 {
		problems = append(problems, refusalProblem{Code: codeOutOfRange, Field: "max_events", Received: input.MaxEvents, Limit: rangeLimit(1, 500), Hint: "set max_events between 1 and 500"})
	}
	if len(input.TestPayloads) > maxSimulationTestPayloads {
		problems = append(problems, refusalProblem{Code: codeTooMany, Field: "test_payloads", Received: len(input.TestPayloads), Limit: maxLimit(maxSimulationTestPayloads, "tests"), Hint: fmt.Sprintf("send at most %d test payloads", maxSimulationTestPayloads)})
	}
	if len(input.Input) > 1<<20 {
		problems = append(problems, refusalProblem{Code: codeTooLarge, Field: "input", Received: len(input.Input), Limit: maxLimit(1<<20, "bytes"), Hint: "reduce the candidate input to at most 1 MiB"})
	}
	return problems
}

type simulationSummary struct {
	ID                string                     `json:"simulation_id,omitempty"`
	Version           int64                      `json:"config_version"`
	Expires           *time.Time                 `json:"expires_at,omitempty"`
	Eligible          bool                       `json:"eligible_for_enforcement"`
	Sampled           int                        `json:"sampled_requests"`
	Judged            int                        `json:"judged_requests"`
	JudgedShare       *float64                   `json:"judged_share,omitempty"`
	Truncated         bool                       `json:"sample_truncated"`
	PreviouslyAllowed int                        `json:"previously_allowed"`
	NewlyBlocked      int                        `json:"newly_blocked"`
	NewlyUnblocked    int                        `json:"newly_unblocked"`
	Unknown           int                        `json:"unknown"`
	UnknownReasons    []simulationUnknownReason  `json:"unknown_reasons,omitempty"`
	Harness           []simulationHarnessResult  `json:"test_results"`
	ReceiptWithheld   *simulationReceiptWithheld `json:"receipt_withheld,omitempty"`
	// ComposedScopes reports every stacked client scope in the candidate
	// snapshot: which policies compose it, in composition order. Assignment
	// changes ride the same simulate-and-save surface as every other policy
	// mutation, so agents see the stacking a candidate produces.
	ComposedScopes []simulationComposition `json:"composed_scopes,omitempty"`
	// Applications reports per-application sampled ordinary traffic and test
	// outcomes for every application the simulation evaluated or the
	// candidate changed, so a multi-application change shows each one.
	Applications []simulationApplicationTraffic `json:"applications,omitempty"`
	// FloodLimitEffects reports each new policy assignment that replaces an
	// application's own saved flood limits, saying whether those limits stay,
	// change or stop blocking.
	FloodLimitEffects []simulationFloodLimitEffect `json:"flood_limit_effects,omitempty"`
	Warnings          []string                     `json:"warnings"`
}

// simulationUnknownReason counts the sampled requests one reason left
// unknown, so the simulation says why it could not judge them.
type simulationUnknownReason struct {
	Reason string `json:"reason"`
	Count  int    `json:"count"`
}

// simulationReceiptWithheld explains why a simulation issued no receipt:
// no_evaluable_evidence when nothing could be judged, failed_tests when one
// or more expected outcomes did not hold (their indexes are listed).
type simulationReceiptWithheld struct {
	Code              string `json:"code"`
	FailedTestIndexes []int  `json:"failed_test_indexes,omitempty"`
}

// Reasons a metadata-only request sample cannot be judged (#873, item 4). The
// values are stable and documented in the simulation gate area file.
const (
	unknownReasonAccess       = "application_access_identity_unknown"
	unknownReasonClientIP     = "client_address_invalid"
	unknownReasonTempBlock    = "temporary_block_uncertain"
	unknownReasonEmergency    = "emergency_rule_uncertain"
	unknownReasonLiveState    = "live_protection_state_not_reconstructable"
	unknownReasonManaged      = "managed_signatures_not_reconstructable"
	unknownReasonUncaptured   = "uncaptured_facts"
	unknownReasonNotRouted    = "application_not_routed"
	unknownShareWarningRatio  = 0.5
	unknownShareDecimalPlaces = 1000
)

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
	Evaluable   bool                `json:"evaluable"`
	Index       int                 `json:"index"`
	Name        string              `json:"name,omitempty"`
	Outcome     string              `json:"outcome"`
	Expected    string              `json:"expected"`
	Passed      bool                `json:"passed"`
	RuleIDs     []int64             `json:"rule_ids,omitempty"`
	Explanation *requestExplanation `json:"explanation,omitempty"`
}

func requiresRuleSimulation(pattern string) bool {
	method, path, _ := strings.Cut(pattern, " ")
	if method == "GET" {
		return false
	}
	if pattern == "PUT /api/application-access/{id}" {
		return true
	}
	if pattern == "PUT /api/application-declarations/{id}" || pattern == "POST /api/field-learning/drafts/accept" || pattern == "POST /api/field-learning/drafts/edit" {
		return true
	}
	if pattern == "POST /api/attacker-group-actions/preview" {
		return false
	}
	if strings.HasPrefix(path, "/api/temporary-blocks") || strings.HasPrefix(path, "/api/emergency-rules") || strings.HasPrefix(path, "/api/attacker-group-actions") {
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
		return "", refused("invalid simulation path", refusalProblem{Code: codeInvalidValue, Field: "path", Hint: "provide a relative /api/ path without a host, fragment or backslash, at most 2048 bytes"})
	}
	var data map[string]any
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	if e = decoder.Decode(&data); e != nil || data == nil {
		return "", refused("provide a candidate input object", refusalProblem{Code: codeMissingField, Field: "input", Hint: "pass the operation's input as one JSON object"})
	}
	if decoder.Decode(new(any)) != io.EOF {
		return "", refused("provide one candidate input object", refusalProblem{Code: codeInvalidValue, Field: "input", Hint: "pass exactly one JSON object"})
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

// consumeSimulation checks the single-use receipt for one live mutation. A
// missing receipt and a stale, expired, used or mismatched one are separate
// stable codes so an agent knows whether to simulate or simulate again (#873).
func (a *App) consumeSimulation(ctx context.Context, tx pgx.Tx, invocation agentInvocation) error {
	stale := refusedAt(http.StatusPreconditionRequired, "simulation is stale, expired, used or does not match this key and operation; simulate again", refusalProblem{Code: codeReceiptStale, Field: "simulation_id", Hint: "run simulate_rule_impact again for this exact operation and configuration, then retry with its new simulation_id"})
	if invocation.SimulationID == "" || len(invocation.SimulationID) > 128 || invocation.CandidateHash == "" {
		return refusedAt(http.StatusPreconditionRequired, "run simulate_rule_impact on this exact operation first and provide simulation_id", refusalProblem{Code: codeReceiptMissing, Field: "simulation_id", Hint: "call simulate_rule_impact with this method, path and input, then retry the same operation with its simulation_id"})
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
	schema := map[string]any{"type": "object", "properties": map[string]any{"method": map[string]any{"type": "string", "enum": []string{"POST", "PUT", "DELETE"}}, "path": map[string]any{"type": "string", "maxLength": 2048}, "input": map[string]any{"type": "object"}, "lookback_minutes": map[string]any{"type": "integer", "minimum": 1, "maximum": 1440, "description": "Minutes of recent access logs to sample (default 60)"}, "max_events": map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "Most access-log rows to sample (default 200)"}, "test_payloads": map[string]any{"type": "array", "maxItems": maxSimulationTestPayloads, "description": fmt.Sprintf("Up to %d synthetic requests evaluated against the candidate", maxSimulationTestPayloads), "items": simulationTestPayloadSchema()}}, "required": []string{"method", "path", "input"}, "additionalProperties": false}
	server.AddTool(&mcp.Tool{Name: "simulate_rule_impact", Description: "Validate an exact proposed live protection mutation in a rolled-back transaction, compile its prospective configuration, and test recent access metadata/authorized retained facts plus optional synthetic requests. Test payloads may also carry websocket_message (one client-to-server WebSocket text message) to evaluate the candidate WebSocket control and message check with the same allow or block decision those layers give live traffic; the handshake's other request layers are not re-evaluated. Never sends requests upstream. Allowed does not mean legitimate; uncaptured data yields unknown. Successful meaningful simulation issues a 2-minute, single-use simulation_id bound to this key, candidate and the configuration the simulated result depends on. Provide it to the live mutation. Expected test assertions must pass. Results report judged_requests, judged_share, unknown_reasons and a low-coverage warning; a new policy assignment over an application's saved flood limits reports flood_limit_effects (stay, change or stop_blocking); without a receipt receipt_withheld carries code no_evaluable_evidence or failed_tests with failed_test_indexes and expires_at is omitted. Refusals return a JSON object with error, code, field, received, limit or allowed, hint and problems.", InputSchema: schema, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		current, ok := ctx.Value(agentContextKey{}).(agentPrincipal)
		if !ok || current.ID != principal.ID {
			return agentError("permission denied"), nil
		}
		var input simulationInput
		decoded, e := decodeSimulationInput(req.Params.Arguments)
		if e != nil {
			return agentRefusalError(invalidSimulationInput(e)), nil
		}
		input = decoded
		summary, e := a.simulateRuleImpact(ctx, current, mux, input)
		if e != nil {
			return agentFailure(e, "simulation unavailable; no live changes were applied"), nil
		}
		raw, marshalErr := json.Marshal(summary)
		if marshalErr != nil {
			return agentFailure(marshalErr, "simulation summary unavailable"), nil //nolint:nilerr // MCP tool failure is reported in the CallToolResult
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}, nil
	})
}

// simulationNoReceiptKey marks a candidate evaluation that must not persist a
// single-use receipt: proposal creation and approval re-evaluation run the
// same evaluation against the present configuration without issuing one.
type simulationNoReceiptKey struct{}

// simulationRun carries the working state of one simulate_rule_impact call
// from its input defaults through the named steps below.
type simulationRun struct {
	a                *App
	principal        agentPrincipal
	mux              *http.ServeMux
	input            simulationInput
	result           simulationSummary
	pattern          string
	scope            string
	digest           string
	proposed         bool
	noReceipt        bool
	issued           bool
	request          *http.Request
	evaluated        map[int64]bool
	tallies          simulationSiteTallies
	known            int
	unknownReasons   map[string]int
	dependency       simulationReceiptDependency
	dependencyDigest string
	state            simulationCandidateState
}

// simulationCandidateState is what the rolled-back candidate evaluation
// learned: the configuration before and after the candidate, the compiled
// candidate snapshot and the per-application effects it produced.
type simulationCandidateState struct {
	before            simulationConfigState
	after             simulationConfigState
	originalSites     map[int64]bool
	originalHostSites map[string]int64
	candidate         *snapshot
	affected          []int64
	allPassed         bool
	failedTests       []int
}

func newSimulationRun(a *App, principal agentPrincipal, mux *http.ServeMux, input simulationInput) *simulationRun {
	if input.LookbackMinutes == 0 {
		input.LookbackMinutes = 60
	}
	if input.MaxEvents == 0 {
		input.MaxEvents = 200
	}
	return &simulationRun{
		a: a, principal: principal, mux: mux, input: input,
		evaluated:      map[int64]bool{},
		tallies:        simulationSiteTallies{},
		unknownReasons: map[string]int{},
		result: simulationSummary{
			Harness: []simulationHarnessResult{},
			Warnings: []string{
				"Recorded allowed requests are not verified legitimate traffic. Uncaptured/redacted facts remain unknown.",
				"Rate state, live connection counts, streaming duration/idle limits, browser clearance, upstream behavior and uncaptured CRS payloads cannot be reconstructed from access metadata.",
			},
		},
	}
}

func (a *App) simulateRuleImpact(parent context.Context, principal agentPrincipal, mux *http.ServeMux, input simulationInput) (result simulationSummary, err error) {
	run := newSimulationRun(a, principal, mux, input)
	run.noReceipt = parent.Value(simulationNoReceiptKey{}) != nil
	defer func() {
		result, err = a.settleSimulationAudit(parent, run, err)
	}()
	err = a.evaluateSimulation(parent, run)
	return run.result, err
}

// settleSimulationAudit writes the agent.simulation_run audit row for a run
// that issued no receipt and returns the outcome to hand back. The caller
// runs it from a defer so a run that unwinds through a panic still leaves its
// row. A row that cannot be written replaces the run's error.
func (a *App) settleSimulationAudit(parent context.Context, run *simulationRun, err error) (simulationSummary, error) {
	if run.issued {
		return run.result, err
	}
	if auditErr := a.recordSimulationRunAudit(parent, run, err); auditErr != nil {
		return run.result, auditErr
	}
	return run.result, err
}

// recordSimulationRunAudit writes the agent.simulation_run audit row for a
// run that issued no receipt: the route template or method label, a receipt
// hash prefix (none here) and the aggregate results. Every run — eligible with
// a withheld receipt, assertion-failed or errored — leaves a row owned by the
// agent key. A row that cannot be written refuses the run's outcome: no
// receipt is ever issued without its audit trail.
func (a *App) recordSimulationRunAudit(ctx context.Context, run *simulationRun, err error) error {
	label := run.pattern
	if label == "" {
		label = simulationAuditLabel(run.input.Method)
	}
	resource := simulationAuditResource(label, "", run.result, simulationAuditErrorCode(err))
	if _, e := a.db.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,'agent.simulation_run',$2)", fmt.Sprintf("agent-key:%d", run.principal.ID), resource); e != nil {
		return apiError{503, "audit store unavailable"}
	}
	return nil
}

// simulationAuditLabel names a run that never resolved a route by its method
// when the method is one of the audited mutations, and unresolved otherwise.
func simulationAuditLabel(method string) string {
	switch method {
	case "POST", "PUT", "DELETE":
		return method
	}
	return "unresolved"
}

// simulationAuditErrorCode renders the outcome code an agent.simulation_run
// audit row records for one run error.
func simulationAuditErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var api apiError
	if errors.As(err, &api) {
		return strconv.Itoa(api.status)
	}
	return "internal"
}

// evaluateSimulation runs one simulation through its steps in order.
func (a *App) evaluateSimulation(parent context.Context, run *simulationRun) error {
	if err := run.validateInput(); err != nil {
		return err
	}
	ctx, release, err := a.acquireSimulationSlot(parent)
	if err != nil {
		return err
	}
	defer release()
	if err = run.resolveRoute(ctx); err != nil {
		return err
	}
	if err = a.runCandidateTransaction(ctx, run); err != nil {
		return err
	}
	return a.finishSimulation(ctx, run)
}

// validateInput refuses broken limits, broken test payloads and a candidate
// that is not one JSON object with a relative /api/ path. It records the
// candidate digest for the receipt binding.
func (run *simulationRun) validateInput() error {
	if problems := simulationLimitProblems(run.input); len(problems) > 0 {
		base := fmt.Sprintf("use lookback 1–1440 minutes, at most 500 log rows, %d tests and 1 MiB input", maxSimulationTestPayloads)
		return refused(refusalDetailMessage(base, problems), problems...)
	}
	if problems := simulationPayloadProblemsAcross(run.input.TestPayloads); len(problems) > 0 {
		base := "invalid test payload"
		return refused(refusalDetailMessage(base, problems), problems...)
	}
	digest, e := simulationCandidateHash(run.input.Method, run.input.Path, run.input.Input)
	if e != nil {
		return e
	}
	run.digest = digest
	return nil
}

// acquireSimulationSlot takes one of the app's simulation work slots under
// the simulation deadline and returns the context and release step.
func (a *App) acquireSimulationSlot(parent context.Context) (context.Context, func(), error) {
	ctx, cancel := context.WithTimeout(parent, a.simulationDeadline())
	select {
	case a.simulationWork <- struct{}{}:
		return ctx, func() {
			<-a.simulationWork
			cancel()
		}, nil
	default:
		cancel()
		return ctx, nil, refusedAt(http.StatusTooManyRequests, "simulation capacity busy; retry", refusalProblem{Code: codeSimulationBusy, Hint: "retry the simulation after another finishes"})
	}
}

// resolveRoute builds the candidate request, resolves its management route
// and refuses a route the key may not simulate or one that needs no receipt.
func (run *simulationRun) resolveRoute(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, run.input.Method, "http://internal"+run.input.Path, bytes.NewReader(run.input.Input))
	if err != nil {
		return refused("invalid candidate request", refusalProblem{Code: codeInvalidValue, Field: "path", Hint: "provide a relative /api/ path the method accepts"})
	}
	request.Header.Set("Content-Type", "application/json")
	run.request = request
	_, run.pattern = run.mux.Handler(request)
	access := resolveSimulationOperation(run.principal, run.pattern)
	run.scope, run.proposed = access.scope, access.proposed
	return simulationRouteRefusal(run.pattern, access)
}

// simulationOperationAccess is the scope and proposal basis a key simulates
// one route under.
type simulationOperationAccess struct {
	allowed  bool
	scope    string
	proposed bool
}

// resolveSimulationOperation decides whether a key may simulate one resolved
// route: through the operation's own scope, or through the propose scope for a
// proposal route.
func resolveSimulationOperation(principal agentPrincipal, pattern string) simulationOperationAccess {
	for _, operation := range agentOperations() {
		if operation.Pattern == pattern && principal.has(operation.Scope) {
			return simulationOperationAccess{allowed: true, scope: operation.Scope}
		}
	}
	if !principal.has("propose") || !proposalRouteAllowed(pattern) {
		return simulationOperationAccess{}
	}
	// A key holding the propose scope may simulate any catalog operation
	// that requires a receipt; the evaluation is rolled back and never
	// applies anything. Credential-bearing operations are excluded from
	// proposals, so they are not simulated under the propose scope either.
	for _, operation := range agentOperations() {
		if operation.Pattern == pattern {
			return simulationOperationAccess{allowed: true, scope: operation.Scope, proposed: true}
		}
	}
	return simulationOperationAccess{}
}

// simulationRouteRefusal answers an unresolvable, unpermitted or unguarded
// candidate route.
func simulationRouteRefusal(pattern string, access simulationOperationAccess) error {
	if access.allowed && requiresRuleSimulation(pattern) {
		return nil
	}
	base := "select a permitted live rule, policy, host, application access, protection or existing-address mutation"
	if pattern == "" {
		return refused(base, refusalProblem{Code: codeNotFound, Field: "path", Hint: "use a management API path from list_management_operations"})
	}
	if !access.allowed {
		return refused(base, refusalProblem{Code: codeNotPermitted, Field: "path", Hint: "choose an operation this key's scopes permit; list_management_operations lists them"})
	}
	return refused(base, refusalProblem{Code: codeNotGuardedMutation, Field: "path", Hint: "this operation needs no simulation receipt; call it directly"})
}

// runCandidateTransaction applies the candidate inside one repeatable-read
// transaction, collects the result, rolls the transaction back and returns.
func (a *App) runCandidateTransaction(ctx context.Context, run *simulationRun) error {
	tx, err := a.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return err
	}
	defer rollbackTx(ctx, tx, "simulation transaction")
	if err = a.loadSimulationBaseline(ctx, tx, run); err != nil {
		return err
	}
	if err = run.applyCandidate(ctx, tx); err != nil {
		return err
	}
	if err = run.compileCandidate(ctx, tx); err != nil {
		return err
	}
	if err = run.reportCandidateChanges(ctx, tx); err != nil {
		return err
	}
	if err = run.sampleAccessLogs(ctx, tx); err != nil {
		return err
	}
	if err = run.runTestPayloads(ctx); err != nil {
		return err
	}
	if err = run.summariseEligibility(); err != nil {
		return err
	}
	// Roll back every candidate configuration and audit write before persisting
	// only the opaque receipt and aggregate summary. No active pointer is swapped.
	return tx.Rollback(ctx)
}

// loadSimulationBaseline reads the configuration version and the stored
// pre-candidate configuration the receipt's dependency digest rests on. The
// candidate is applied inside the transaction afterwards, so the pre-candidate
// rows are read first.
func (a *App) loadSimulationBaseline(ctx context.Context, tx pgx.Tx, run *simulationRun) error {
	if err := tx.QueryRow(ctx, "SELECT version FROM config_version WHERE id").Scan(&run.result.Version); err != nil {
		return err
	}
	before, err := loadSimulationConfigState(ctx, tx)
	if err != nil {
		return err
	}
	run.state.before = before
	originalSites, originalHostSites, err := loadEnabledSiteHosts(ctx, tx)
	if err != nil {
		return err
	}
	run.state.originalSites, run.state.originalHostSites = originalSites, originalHostSites
	return nil
}

// applyCandidate runs the candidate mutation through the management handler
// inside the simulation transaction and appends frozen-rule warnings when the
// candidate can change rule-library rows or the policies that copy them.
func (run *simulationRun) applyCandidate(ctx context.Context, tx pgx.Tx) error {
	invocation := agentInvocation{Principal: run.principal, Pattern: run.pattern, Scope: run.scope, CandidateHash: run.digest, Proposed: run.proposed}
	simulated := context.WithValue(ctx, simulationTransactionKey{}, tx)
	request := run.request.WithContext(context.WithValue(simulated, agentInvocationKey{}, invocation))
	output := &agentOutput{header: http.Header{}, status: 200}
	run.mux.ServeHTTP(output, request)
	if output.status >= 400 {
		return candidateRefusal(output, run.pattern)
	}
	if !simulationRuleLibraryTouched(run.pattern) {
		return nil
	}
	warnings, err := run.a.frozenRuleWarnings(ctx, tx, run.state.before)
	if err != nil {
		return err
	}
	run.result.Warnings = append(run.result.Warnings, warnings...)
	return nil
}

// compileCandidate builds the candidate snapshot and reports its stacked
// client scopes.
func (run *simulationRun) compileCandidate(ctx context.Context, tx pgx.Tx) error {
	candidate, err := run.a.buildSnapshot(ctx, tx, run.result.Version+1)
	if err != nil {
		return err
	}
	run.state.candidate = candidate
	run.reportComposedScopes()
	return nil
}

// reportComposedScopes lists the stacked scopes the candidate compiles
// (union-at-merge), so agents see exactly which policies compose each client
// scope. A key with an application scope sees its own applications only.
func (run *simulationRun) reportComposedScopes() {
	run.result.ComposedScopes = []simulationComposition{}
	for _, site := range run.composedScopeSites() {
		for _, binding := range run.state.candidate.policyBindings[site] {
			if len(binding.Contributors) >= 2 {
				run.result.ComposedScopes = append(run.result.ComposedScopes, composedScopeSummary(site, binding))
			}
		}
	}
}

// composedScopeSites returns the candidate's policy-bound applications in id
// order, limited to the key's application scope when it has one.
func (run *simulationRun) composedScopeSites() []int64 {
	siteIDs := make([]int64, 0, len(run.state.candidate.policyBindings))
	for site := range run.state.candidate.policyBindings {
		if run.principal.ApplicationScope != nil && !scopeCovers(run.principal.ApplicationScope, []int64{site}) {
			continue
		}
		siteIDs = append(siteIDs, site)
	}
	sort.Slice(siteIDs, func(i, j int) bool { return siteIDs[i] < siteIDs[j] })
	return siteIDs
}

// composedScopeSummary renders one stacked binding's composition report.
func composedScopeSummary(site int64, binding compiledPolicyBinding) simulationComposition {
	cidrs := make([]string, 0, len(binding.CIDRs))
	for _, prefix := range binding.CIDRs {
		cidrs = append(cidrs, prefix.String())
	}
	scope := simulationComposition{Site: site, SourceCIDRs: cidrs, Policies: []composedPolicySummary{}}
	for _, contributor := range binding.Contributors {
		scope.Policies = append(scope.Policies, composedPolicySummary{ID: contributor.ID, Name: contributor.Name, Priority: contributor.Priority})
	}
	return scope
}

// reportCandidateChanges reads the post-candidate state once: it names the
// applications the candidate changed for the per-application report and the
// receipt dependency, and reports flood-limit effects and warnings.
func (run *simulationRun) reportCandidateChanges(ctx context.Context, tx pgx.Tx) error {
	after, err := loadSimulationConfigState(ctx, tx)
	if err != nil {
		return err
	}
	run.state.after = after
	affected, err := simulationChangedSites(run.state.before, after)
	if err != nil {
		return err
	}
	run.state.affected = affected
	floodEffects, floodWarnings, err := simulationFloodLimitEffects(run.state.before, after, run.state.candidate)
	if err != nil {
		return err
	}
	run.result.FloodLimitEffects = floodEffects
	run.result.Warnings = append(run.result.Warnings, floodWarnings...)
	return nil
}

// sampleAccessLogs evaluates the sampled recent access metadata against the
// candidate snapshot and fills the judged counts and unknown reasons.
func (run *simulationRun) sampleAccessLogs(ctx context.Context, tx pgx.Tx) error {
	query, args := run.accessLogQuery()
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	if err = run.scanSampleRows(ctx, rows); err != nil {
		return err
	}
	if err = rows.Err(); err != nil {
		return err
	}
	run.summariseSample()
	return nil
}

// accessLogQuery builds the metadata sample query: a key with an application
// scope samples its own applications only, and only a key with the evidence
// scope receives retained facts.
func (run *simulationRun) accessLogQuery() (string, []any) {
	logQuery := `SELECT l.id,l.site_id,l.method,l.peer,l.country,l.blocked,CASE WHEN $3 THEN coalesce(t.data,'{}'::jsonb) ELSE '{}'::jsonb END FROM access_logs l LEFT JOIN traffic_evidence t ON t.id=l.event_id AND t.expires_at>now() AND t.at>now()-` + evidenceRetentionWindowSQL + ` WHERE l.at>now()-$1::integer*interval '1 minute'`
	logArgs := []any{run.input.LookbackMinutes, run.input.MaxEvents + 1, run.principal.has("evidence")}
	if run.principal.ApplicationScope != nil {
		logQuery += " AND l.site_id=ANY($4)"
		logArgs = append(logArgs, run.principal.ApplicationScope)
	}
	logQuery += " ORDER BY l.id DESC LIMIT $2"
	return logQuery, logArgs
}

// scanSampleRows walks the sampled rows up to max_events, marking the sample
// truncated when another row exists.
func (run *simulationRun) scanSampleRows(ctx context.Context, rows pgx.Rows) error {
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		sample, err := readSampledAccessLog(rows)
		if err != nil {
			return err
		}
		if run.result.Sampled == run.input.MaxEvents {
			run.result.Truncated = true
			break
		}
		if err = run.applySample(sample); err != nil {
			return err
		}
	}
	return nil
}

// sampledAccessLog is one scanned access-log row and its stored evidence.
type sampledAccessLog struct {
	id, site              int64
	method, peer, country string
	blocked               bool
	raw                   []byte
}

func readSampledAccessLog(rows pgx.Rows) (sampledAccessLog, error) {
	var sample sampledAccessLog
	err := rows.Scan(&sample.id, &sample.site, &sample.method, &sample.peer, &sample.country, &sample.blocked, &sample.raw)
	return sample, err
}

// applySample counts one sampled request, decodes its evidence and records
// the candidate's verdict for it.
func (run *simulationRun) applySample(sample sampledAccessLog) error {
	run.result.Sampled++
	run.evaluated[sample.site] = true
	tally := run.tallies.at(sample.site)
	tally.sample(sample.peer)
	if !sample.blocked {
		run.result.PreviouslyAllowed++
		tally.previouslyAllowed++
	}
	var evidence TrafficEvidence
	if err := json.Unmarshal(sample.raw, &evidence); err != nil {
		return err
	}
	outcome, reason := simulationSampleOutcome(run.state.candidate, sample, evidence, run.state.originalSites)
	run.recordSampleOutcome(sample, tally, outcome, reason)
	return nil
}

// simulationSampleOutcome evaluates one sampled request from retained
// metadata only; a request for an application the candidate does not route is
// unknown as not routed.
func simulationSampleOutcome(snapshot *snapshot, sample sampledAccessLog, evidence TrafficEvidence, originalSites map[int64]bool) (string, string) {
	get := simulationSampleFactGetter(sample, evidence)
	outcome, _, reason := simulationMetadata(snapshot, sample.site, sample.peer, sample.country, get)
	if outcome == "unroutable" && !originalSites[sample.site] {
		return "unknown", unknownReasonNotRouted
	}
	return outcome, reason
}

// simulationSampleFactGetter reads the metadata facts a sampled request
// carries. Identity claims are intentionally absent from retained traffic.
func simulationSampleFactGetter(sample sampledAccessLog, evidence TrafficEvidence) func(string, string) Fact {
	return func(field, key string) Fact {
		if field == "method" {
			return Fact{State: "present", Values: []string{sample.method}}
		}
		if field == "client_ip" {
			return Fact{State: "present", Values: []string{sample.peer}}
		}
		if evidence.SchemaVersion == 1 {
			return evidenceFact(evidence, field, key)
		}
		return Fact{State: "unknown"}
	}
}

// recordSampleOutcome updates the run and per-application tallies with one
// sampled request's verdict.
func (run *simulationRun) recordSampleOutcome(sample sampledAccessLog, tally *simulationSiteTally, outcome, reason string) {
	if outcome == "unknown" {
		run.result.Unknown++
		tally.unknown++
		if reason == "" {
			reason = unknownReasonUncaptured
		}
		run.unknownReasons[reason]++
		return
	}
	run.known++
	if !sample.blocked && (outcome == "block" || outcome == "unroutable") {
		run.result.NewlyBlocked++
		tally.newlyBlocked++
		tally.newlyBlockedClients[sample.peer] = true
	}
	if sample.blocked && outcome == "allow" {
		run.result.NewlyUnblocked++
		tally.newlyUnblocked++
		tally.newlyUnblockedClients[sample.peer] = true
	}
}

// summariseSample fills the judged counts, share and sorted unknown reasons.
func (run *simulationRun) summariseSample() {
	run.result.Judged = run.result.Sampled - run.result.Unknown
	if run.result.Sampled > 0 {
		share := math.Round(float64(run.result.Judged)/float64(run.result.Sampled)*unknownShareDecimalPlaces) / unknownShareDecimalPlaces
		run.result.JudgedShare = &share
	}
	run.result.UnknownReasons = sortedUnknownReasons(run.unknownReasons)
}

// runTestPayloads evaluates every synthetic test payload against the
// candidate snapshot on the isolated harness and warns on low coverage.
func (run *simulationRun) runTestPayloads(ctx context.Context) error {
	run.state.allPassed = true
	run.state.failedTests = []int{}
	harnessApp, releaseHarness := run.a.newSimulationHarness()
	defer releaseHarness()
	for index, payload := range run.input.TestPayloads {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := run.evaluateTestPayload(ctx, harnessApp, index, payload); err != nil {
			return err
		}
	}
	run.warnLowCoverage()
	return nil
}

// warnLowCoverage adds the warning shown when most sampled requests could not
// be judged and no test payloads were sent.
func (run *simulationRun) warnLowCoverage() {
	if run.result.Sampled == 0 || len(run.input.TestPayloads) != 0 {
		return
	}
	if float64(run.result.Unknown)/float64(run.result.Sampled) > unknownShareWarningRatio {
		run.result.Warnings = append(run.result.Warnings, fmt.Sprintf("Most sampled requests could not be judged (%d of %d unknown) and no test payloads were sent; add representative test_payloads before relying on this simulation.", run.result.Unknown, run.result.Sampled))
	}
}

// simulationTestResult carries one test payload's evaluation into its
// result record.
type simulationTestResult struct {
	index       int
	payload     simulationPayload
	knownHost   bool
	tally       *simulationSiteTally
	explanation requestExplanation
}

// evaluateTestPayload evaluates one synthetic test payload for the run's key
// and records its result. A payload naming another application's host is not
// evaluated and cannot contribute to the receipt.
func (run *simulationRun) evaluateTestPayload(ctx context.Context, harnessApp *App, index int, payload simulationPayload) error {
	site, knownHost := payloadHostSite(run.state.candidate, run.state.originalHostSites, requestHost(payload.Host))
	if knownHost {
		run.evaluated[site] = true
	}
	if knownHost && run.principal.ApplicationScope != nil && !scopeCovers(run.principal.ApplicationScope, []int64{site}) {
		run.result.Harness = append(run.result.Harness, simulationHarnessResult{Index: index, Name: payload.Name, Outcome: "unknown", Expected: payload.Expected})
		return nil
	}
	explanation, err := simulatePayloadExplanation(ctx, harnessApp, run.state.candidate, payload)
	if err != nil {
		return err
	}
	var tally *simulationSiteTally
	if knownHost {
		tally = run.tallies.at(site)
	}
	run.recordTestOutcome(simulationTestResult{index: index, payload: payload, knownHost: knownHost, tally: tally, explanation: explanation})
	return nil
}

// recordTestOutcome applies one test payload's verdict to the pass/fail
// flags, the per-application tally and the reported test result list.
func (run *simulationRun) recordTestOutcome(result simulationTestResult) {
	outcome, ids := result.explanation.Decision, customRuleResultIDs(result.explanation)
	evaluable := outcome != "unknown" && result.knownHost
	pass := evaluable && (result.payload.Expected == "" || result.payload.Expected == outcome)
	run.state.allPassed = run.state.allPassed && pass
	if !pass {
		run.state.failedTests = append(run.state.failedTests, result.index)
	}
	if result.tally != nil {
		if pass {
			result.tally.testsPassed++
		} else {
			result.tally.testsFailed++
		}
	}
	run.result.Harness = append(run.result.Harness, simulationHarnessResult{Index: result.index, Name: result.payload.Name, Outcome: outcome, Expected: result.payload.Expected, Passed: pass, RuleIDs: ids, Evaluable: evaluable, Explanation: &result.explanation})
	if evaluable {
		run.known++
	}
}

// summariseEligibility records the per-application report and, for an
// eligible candidate, the receipt's dependency references and digest, taken
// from the pre-candidate state while the transaction still holds it.
func (run *simulationRun) summariseEligibility() error {
	// The receipt depends on the configuration the simulation evaluated: the
	// applications whose traffic or test payloads it evaluated, plus those
	// the candidate changes.
	run.result.Eligible = run.known > 0 && run.state.allPassed
	run.result.Applications = run.tallies.report(run.state.before, run.evaluated, run.state.affected)
	if !run.result.Eligible {
		return nil
	}
	relevant := map[int64]bool{}
	for site := range run.evaluated {
		relevant[site] = true
	}
	for _, site := range run.state.affected {
		relevant[site] = true
	}
	dependency, err := simulationReceiptReferences(run.state.before, run.state.after, sortedSiteIDs(relevant))
	if err != nil {
		return err
	}
	digest, err := simulationDependencyDigest(run.state.before, dependency, run.state.originalHostSites)
	if err != nil {
		return err
	}
	run.dependency = dependency
	run.dependencyDigest = digest
	return nil
}

// finishSimulation withholds the receipt from an ineligible run, returns an
// eligible no-receipt evaluation to its caller, and issues the single-use
// receipt otherwise.
func (a *App) finishSimulation(ctx context.Context, run *simulationRun) error {
	if !run.result.Eligible {
		run.withholdReceipt()
		return nil
	}
	if run.noReceipt {
		return nil
	}
	return run.issueReceipt(ctx)
}

// withholdReceipt records why an ineligible run issued no receipt: no
// evaluable evidence when nothing could be judged, failed tests (with their
// indexes) when an expected outcome did not hold.
func (run *simulationRun) withholdReceipt() {
	withheld := &simulationReceiptWithheld{Code: codeReceiptWithheld, FailedTestIndexes: run.state.failedTests}
	if run.known > 0 {
		withheld.Code = codeReceiptFailedTest
	}
	run.result.ReceiptWithheld = withheld
	run.result.Warnings = append(run.result.Warnings, "No receipt issued: provide evaluable traffic/test payloads and resolve failed expected outcomes.")
}

// issueReceipt mints the two-minute single-use receipt and stores its hash,
// summary and dependency in their own transaction with the receipt's audit
// row, committing both atomically.
func (run *simulationRun) issueReceipt(ctx context.Context) error {
	run.result.ID = token()
	expires := time.Now().Add(2 * time.Minute)
	run.result.Expires = &expires
	summary, err := simulationReceiptSummary(run.result)
	if err != nil {
		return err
	}
	receiptTx, err := run.a.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackTx(ctx, receiptTx, "simulation receipt")
	if err = run.storeReceipt(ctx, receiptTx, summary); err != nil {
		return err
	}
	run.issued = true
	return nil
}

// simulationReceiptSummary marshals the stored receipt summary: its bearer
// token is replaced by its hash and never stored.
func simulationReceiptSummary(summary simulationSummary) ([]byte, error) {
	saved := summary
	saved.ID = "" // Store only the receipt hash, never its bearer value.
	return json.Marshal(saved)
}

// storeReceipt writes the receipt, its audit row and commits both in the
// receipt transaction.
func (run *simulationRun) storeReceipt(ctx context.Context, tx pgx.Tx, summary []byte) error {
	if err := run.lockActiveAgentKey(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM mcp_simulations WHERE expires_at<=now()"); err != nil {
		return err
	}
	if err := run.insertReceipt(ctx, tx, summary); err != nil {
		return err
	}
	// The receipt and its audit row commit atomically: a failed audit write
	// refuses the receipt.
	if _, err := tx.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,'agent.simulation_run',$2)", fmt.Sprintf("agent-key:%d", run.principal.ID), simulationAuditResource(run.pattern, receiptIdentifier(run.result.ID), run.result, "")); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// lockActiveAgentKey serializes each principal's quota across replicas and
// refuses a receipt for a key that is no longer active. No config lock is held
// while the offline harness runs.
func (run *simulationRun) lockActiveAgentKey(ctx context.Context, tx pgx.Tx) error {
	var active bool
	if err := tx.QueryRow(ctx, "SELECT revoked_at IS NULL AND expires_at>now() FROM agent_keys WHERE id=$1 FOR UPDATE", run.principal.ID).Scan(&active); err != nil {
		return err
	}
	if active {
		return nil
	}
	return refusedAt(403, "agent key is no longer active", refusalProblem{Code: codePermission, Field: "simulation_id", Hint: "the key expired or was revoked; use an active key"})
}

// insertReceipt stores the receipt row when the configuration version still
// matches and the key holds fewer than 100 stored receipts, refusing a
// conflict otherwise.
func (run *simulationRun) insertReceipt(ctx context.Context, tx pgx.Tx, summary []byte) error {
	dependencyJSON, err := json.Marshal(run.dependency)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO mcp_simulations(token_hash,agent_id,candidate_hash,config_version,expires_at,summary,dependency,dependency_digest) SELECT $1,$2,$3,$4,$5,$6,$7,$8 WHERE (SELECT version FROM config_version WHERE id)=$4 AND (SELECT count(*) FROM mcp_simulations WHERE agent_id=$2)<100`, hash(run.result.ID), run.principal.ID, run.digest, run.result.Version, *run.result.Expires, summary, dependencyJSON, run.dependencyDigest)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	return refusedAt(409, "configuration changed or simulation quota reached; simulate again later", refusalProblem{Code: codeConflict, Field: "simulation_id", Hint: "simulate again after the configuration settles; a key holds at most 100 unexpired receipts"})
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

// simulationMetadata evaluates one sampled request from retained metadata
// only. Beside the outcome and matched custom rule ids it returns the reason
// a request could not be judged, so unknown_reasons says what the simulation
// could not check (#873).
func simulationMetadata(snapshot *snapshot, site int64, peer, country string, get func(string, string) Fact) (string, []int64, string) {
	route := simulationSiteRoute(snapshot, site)
	if route == nil {
		return "unroutable", nil, unknownReasonNotRouted
	}
	if route.site.AccessRequired {
		// Identity claims are intentionally absent from retained traffic.
		return "unknown", nil, unknownReasonAccess
	}
	ip, e := netip.ParseAddr(peer)
	if e != nil {
		return "unknown", nil, unknownReasonClientIP
	}
	matched, tempUncertain := temporaryBlockMatchesPath(snapshot.temporaryBlocks[site], ip, get, time.Now())
	if matched {
		return "block", nil, ""
	}
	if attackerGroupActionBlockMatches(snapshot.groupActions[site], ip, time.Now()) {
		return "block", nil, ""
	}
	policy, rules, selected := simulationPolicyFor(snapshot, site, ip)
	if outcome := simulationPolicyGate(policy, ip, country); outcome != "" {
		return outcome, nil, ""
	}
	blocked, ids, emergencyUnknown, ruleUnknown := simulationRuleMatches(snapshot, site, rules, get)
	if blocked {
		return "block", ids, ""
	}
	if contractEnforcementActive(snapshot, site) {
		// Retained metadata cannot decide a full contract validation (body,
		// headers and query schema), so enforcement keeps the sample unknown.
		return "unknown", ids, unknownReasonUncaptured
	}
	reason := simulationUnknownCause(policy, selected, tempUncertain, emergencyUnknown, ruleUnknown)
	if reason != "" {
		return "unknown", ids, reason
	}
	return "allow", ids, ""
}

// simulationSiteRoute finds the candidate snapshot route of one application.
func simulationSiteRoute(snapshot *snapshot, site int64) *route {
	for _, r := range snapshot.routes {
		if r.site.ID == site {
			return r
		}
	}
	return nil
}

// simulationPolicyFor picks the protection settings and rules a sampled
// request evaluates against.
func simulationPolicyFor(snapshot *snapshot, site int64, ip netip.Addr) (*protectionPolicy, []compiledRule, *compiledPolicyBinding) {
	policy := snapshot.protection[site]
	rules := snapshot.rules[site]
	selected := selectPolicy(snapshot.policyBindings[site], ip, true)
	if selected != nil {
		policy = selected.Protection
		rules = selected.Rules
	}
	return policy, rules, selected
}

// simulationPolicyGate applies the network access decisions that answer from
// stored routing and settings alone.
func simulationPolicyGate(policy *protectionPolicy, ip netip.Addr, country string) string {
	if policy == nil {
		return ""
	}
	network := policy.network.evaluate(ip, true, func() string { return country })
	if network.Blocked {
		return "block"
	}
	if network.BypassWAF {
		return "allow"
	}
	return ""
}

// simulationRuleMatches evaluates emergency and custom rules against the
// retained metadata, returning matched ids and which rule families stayed
// uncertain.
func simulationRuleMatches(snapshot *snapshot, site int64, rules []compiledRule, get func(string, string) Fact) (bool, []int64, bool, bool) {
	ids := []int64{}
	emergencyUnknown := false
	if emergencyIDs, blocked, uncertain := emergencyRuleSimulation(snapshot.emergencyRules[site], get, time.Now()); blocked {
		return true, emergencyIDs, false, false
	} else if uncertain {
		emergencyUnknown = true
	} else {
		ids = append(ids, emergencyIDs...)
	}
	ruleUnknown := false
	for _, rule := range rules {
		if rule.PolicyID == 0 && !time.Now().Before(rule.Expires) {
			continue
		}
		match := rule.evaluate(get)
		if match == "unknown" {
			ruleUnknown = true
		}
		if match == "matched" {
			ids = append(ids, rule.ID)
			// Deception actions answer at the gateway — the simulated
			// client never reaches the real application — so they carry
			// the block verdict like a plain blocking rule.
			if rule.Action == "block" || deceptionAction(rule.Action) {
				return true, ids, emergencyUnknown, ruleUnknown
			}
		}
	}
	return false, ids, emergencyUnknown, ruleUnknown
}

// simulationUnknownReason names why one sampled request could not be judged,
// preferring the most general cause.
func simulationUnknownCause(policy *protectionPolicy, selected *compiledPolicyBinding, tempUncertain, emergencyUnknown, ruleUnknown bool) string {
	switch {
	case policy != nil && (policy.Mode == "block" || policy.BotMode == "block"):
		return unknownReasonLiveState
	case selected != nil && selected.ManagedKey != "":
		return unknownReasonManaged
	case tempUncertain:
		return unknownReasonTempBlock
	case emergencyUnknown:
		return unknownReasonEmergency
	case ruleUnknown:
		return unknownReasonUncaptured
	}
	return ""
}

// sortedUnknownReasons turns reason counts into the stable list the summary
// reports: highest count first, ties by reason name.
func sortedUnknownReasons(counts map[string]int) []simulationUnknownReason {
	out := make([]simulationUnknownReason, 0, len(counts))
	for reason, count := range counts {
		out = append(out, simulationUnknownReason{Reason: reason, Count: count})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Reason < out[j].Reason
	})
	return out
}

// candidateRefusal turns the management handler's refusal for one candidate
// into the simulation's refusal: the inner code, field, received value, limit,
// allowed values and hint carry through and the sentence names the candidate
// step (#873). A handler refusal without structured detail keeps today's
// sentence.
func candidateRefusal(output *agentOutput, pattern string) error {
	var body struct {
		Error string `json:"error"`
		refusalProblem
		Problems []refusalProblem `json:"problems,omitempty"`
	}
	if e := json.Unmarshal(output.Bytes(), &body); e == nil {
		if body.Code != "" {
			problems := body.Problems
			if len(problems) == 0 {
				problems = []refusalProblem{body.refusalProblem}
			}
			return refused("candidate validation failed: "+body.Error, problems...)
		}
		if body.Error != "" {
			return refused("candidate validation failed: "+body.Error, refusalProblem{Code: codeCandidateInvalid, Field: "input", Hint: "correct the candidate input for " + pattern})
		}
	}
	return refused("candidate validation failed: "+output.String(), refusalProblem{Code: codeCandidateInvalid, Field: "input", Hint: "correct the candidate input for " + pattern})
}
