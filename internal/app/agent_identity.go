package app

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// addAgentIdentity registers get_agent_identity: a key reads its own id, name
// and audit actor so it can filter the audit trail for its own changes without
// the agent_admin scope (#557). Only metadata of the calling key is returned.
func addAgentIdentity(server *mcp.Server, principal agentPrincipal) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "get_agent_identity",
		Description: "Read the calling agent key's own identity metadata: id, name, actor, scopes and boundary. Use actor as the actor filter on GET /api/audit. No admin scope is needed.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		return nil, map[string]any{
			"id":       principal.ID,
			"name":     principal.Name,
			"actor":    agentActorName(principal.ID),
			"scopes":   principal.Scopes,
			"boundary": agentBoundaryJSON(principal),
		}, nil
	})
}
