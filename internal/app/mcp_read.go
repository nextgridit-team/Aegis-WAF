package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// agentOperationSchema wraps the shared operation input shape. The read tool
// publishes only GET without the mutation receipt field; the general tool
// allows the mutation methods and keeps GET for existing clients.
func agentOperationSchema(properties map[string]any) map[string]any {
	return map[string]any{
		"type":                 "object",
		"properties":           properties,
		"required":             []string{"method", "path"},
		"additionalProperties": false,
	}
}

func agentOperationInputSchema() map[string]any {
	return agentOperationSchema(map[string]any{
		"method":        map[string]any{"type": "string", "enum": []string{"GET", "POST", "PUT", "DELETE"}},
		"path":          map[string]any{"type": "string", "maxLength": 2048},
		"simulation_id": map[string]any{"type": "string", "maxLength": 128},
		"input":         map[string]any{"type": "object"},
	})
}

func agentReadInputSchema() map[string]any {
	return agentOperationSchema(map[string]any{
		"method": map[string]any{"type": "string", "enum": []string{"GET"}},
		"path":   map[string]any{"type": "string", "maxLength": 2048},
		"input":  map[string]any{"type": "object"},
	})
}

// agentReadExclusions are catalog GET patterns that interact with an outside
// service instead of only reading stored state. GET /api/acme/directory makes
// an outbound HTTPS request to the caller's url parameter, so it needs the
// operator confirmation management_operation asks for and stays off the
// automatically approvable read tool.
var agentReadExclusions = map[string]bool{"GET /api/acme/directory": true}

// agentReadCatalog returns the management catalog without the excluded
// interacting operations, so a registered read route never reaches them.
func agentReadCatalog() map[string]string {
	allowed := map[string]string{}
	for pattern, scope := range agentOperationCatalog() {
		if !agentReadExclusions[pattern] {
			allowed[pattern] = scope
		}
	}
	return allowed
}

// agentOperationTool dispatches one catalog operation for management_read or
// management_operation. Both share the same scope check, application boundary,
// handlers and audit; the read tool's catalog leaves out interacting
// operations, and it refuses any method other than an exact GET before a
// request is built.
type agentOperationTool struct {
	app       *App
	allowed   map[string]string
	mux       *http.ServeMux
	principal agentPrincipal
	readOnly  bool
}

func (t agentOperationTool) call(ctx context.Context, _ *mcp.CallToolRequest, input agentOperationRequest) (*mcp.CallToolResult, any, error) {
	current, ok := ctx.Value(agentContextKey{}).(agentPrincipal)
	if !ok || current.ID != t.principal.ID {
		return agentError("permission denied"), nil, nil
	}
	if t.readOnly && input.Method != "GET" {
		return agentRefusalResult(newRefusal("management_read only performs GET operations", refusalProblem{Code: codeNotPermitted, Field: "method", Received: input.Method, Allowed: []string{"GET"}, Hint: "use management_operation for changes"})), nil, nil
	}
	r, u, payload, e := buildAgentOperation(ctx, input)
	if e != nil {
		return agentRefusalError(e), nil, nil
	}
	pattern, scope, e := resolveAgentOperation(t.mux, t.allowed, current, r, u)
	if e != nil {
		if msg := t.interactingRefusal(r); msg != "" {
			return agentRefusalResult(newRefusal(msg, refusalProblem{Code: codeNotPermitted, Field: "path", Hint: "call this GET with management_operation instead of management_read"})), nil, nil
		}
		return agentRefusalError(e), nil, nil
	}
	actor := fmt.Sprintf("agent-key:%d", current.ID)
	if _, e = t.app.db.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,'agent.management_called',$2)", actor, pattern); e != nil {
		return nil, nil, errors.New("audit store unavailable")
	}
	candidate, e := simulationCandidateHash(input.Method, input.Path, payload)
	if e != nil {
		return agentRefusalError(e), nil, nil
	}
	r = r.WithContext(context.WithValue(ctx, agentInvocationKey{}, agentInvocation{Principal: current, Pattern: pattern, Scope: scope, SimulationID: input.SimulationID, CandidateHash: candidate}))
	output := &agentOutput{header: http.Header{}, status: 200}
	t.mux.ServeHTTP(output, r)
	result := &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: output.String()}}, IsError: output.status >= 400}
	return result, nil, nil
}

func agentBoolHint(value bool) *bool { return &value }

// interactingRefusal returns the refusal message when the read tool reached an
// operation excluded from its catalog, and "" for every other request.
func (t agentOperationTool) interactingRefusal(r *http.Request) string {
	if !t.readOnly {
		return ""
	}
	if _, pattern := t.mux.Handler(r); agentReadExclusions[pattern] {
		return "this GET contacts an external service and is available only through management_operation"
	}
	return ""
}

// addManagementRead registers the read-only operation tool. It carries the
// read-only hint for every key regardless of the key's scopes; dispatch still
// requires the route's normal scope and the key's application boundary, and
// its catalog leaves out interacting operations.
func (a *App) addManagementRead(server *mcp.Server, mux *http.ServeMux, principal agentPrincipal) {
	tool := agentOperationTool{app: a, allowed: agentReadCatalog(), mux: mux, principal: principal, readOnly: true}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "management_read",
		Description: "Perform any permitted read-only Aegis management GET operation with method \"GET\". Refuses every other method and operations that contact an external service (such as the CA directory lookup, which stays on management_operation). Discover routes/scopes using list_management_operations and payloads using get_management_contract. Uses the same handlers, scopes, application boundaries, validation and audits as the dashboard. Cannot create accounts, sessions or new MCP keys; cannot read stored secrets.",
		InputSchema: agentReadInputSchema(),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, tool.call)
}
