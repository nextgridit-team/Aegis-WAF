package app

import "testing"

func TestPrometheusAgentToolLabelsCoverRegisteredTools(t *testing.T) {
	a := &App{}
	for _, tool := range a.agentTools() {
		if got := boundedAgentTool(tool.name); got != tool.name {
			t.Errorf("boundedAgentTool(%q) = %q, want %q", tool.name, got, tool.name)
		}
	}
	if got := boundedAgentTool("not_a_registered_tool"); got != "unknown" {
		t.Errorf("boundedAgentTool(unregistered name) = %q, want unknown", got)
	}
}
