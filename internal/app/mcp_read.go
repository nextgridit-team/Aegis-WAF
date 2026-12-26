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

// agentOperationTool dispatches one catalog operation for management_read or
// management_operation. Both share the same catalog, scope check, application
// boundary, handlers and audit; the read tool refuses any method other than an
// exact GET before a request is built.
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
		return agentError("management_read only performs GET operations"), nil, nil
	}
	r, u, payload, e := buildAgentOperation(ctx, input)
	if e != nil {
		return agentError(e.Error()), nil, nil
	}
	pattern, scope, e := resolveAgentOperation(t.mux, t.allowed, current, r, u)
	if e != nil {
		return agentError(e.Error()), nil, nil
	}
	actor := fmt.Sprintf("agent-key:%d", current.ID)
	if _, e = t.app.db.Exec(ctx, "INSERT INTO audit_events(actor,action,resource) VALUES($1,'agent.management_called',$2)", actor, pattern); e != nil {
		return nil, nil, errors.New("audit store unavailable")
	}
	candidate, e := simulationCandidateHash(input.Method, input.Path, payload)
	if e != nil {
		return nil, nil, errors.New("invalid operation candidate")
	}
	r = r.WithContext(context.WithValue(ctx, agentInvocationKey{}, agentInvocation{Principal: current, Pattern: pattern, Scope: scope, SimulationID: input.SimulationID, CandidateHash: candidate}))
	output := &agentOutput{header: http.Header{}, status: 200}
	t.mux.ServeHTTP(output, r)
	result := &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: output.String()}}, IsError: output.status >= 400}
	return result, nil, nil
}

func agentBoolHint(value bool) *bool { return &value }

// addManagementRead registers the read-only operation tool. It carries the
// read-only hint for every key regardless of the key's scopes; dispatch still
// requires the route's normal scope and the key's application boundary.
func (a *App) addManagementRead(server *mcp.Server, allowed map[string]string, mux *http.ServeMux, principal agentPrincipal) {
	tool := agentOperationTool{app: a, allowed: allowed, mux: mux, principal: principal, readOnly: true}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "management_read",
		Description: "Perform any permitted read-only Aegis management GET operation with method \"GET\". Refuses every other method. Discover routes/scopes using list_management_operations and payloads using get_management_contract. Uses the same handlers, scopes, application boundaries, validation and audits as the dashboard. Cannot create accounts, sessions or new MCP keys; cannot read stored secrets.",
		InputSchema: agentReadInputSchema(),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, tool.call)
}
