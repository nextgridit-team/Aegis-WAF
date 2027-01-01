package app

import "testing"

// TestPrometheusAgentToolLabelsCoverRegisteredTools walks every tool the
// agent server actually registers — including the tools added outside
// agentTools() by the addAgent* helpers — and requires the bounded metric
// label of each to equal its name, so a tool registered by a new path that
// boundedAgentTool does not name fails here instead of counting under
// unknown.
func TestPrometheusAgentToolLabelsCoverRegisteredTools(t *testing.T) {
	registered := agentSkillRegisteredTools(t)
	if len(registered) == 0 {
		t.Fatal("the agent server registered no tools")
	}
	for name := range registered {
		if got := boundedAgentTool(name); got != name {
			t.Errorf("boundedAgentTool(%q) = %q, want %q", name, got, name)
		}
	}
	if got := boundedAgentTool("not_a_registered_tool"); got != "unknown" {
		t.Errorf("boundedAgentTool(unregistered name) = %q, want unknown", got)
	}
}
