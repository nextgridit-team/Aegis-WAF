package app

import (
	"fmt"
	"sort"
	"testing"
)

// TestWebsocketCommandNameScan pins the command-name share of the cheap first
// check: names from the rule set's own lists at command positions send the
// message to the full engine, while ordinary chat that merely begins with an
// everyday word stays cheap.
func TestWebsocketCommandNameScan(t *testing.T) {
	suspicious := []string{
		"netstat -ant", "printenv", "Netstat -ant", "PrintEnv",
		"gzip -d", "readelf /bin/ls", "docker-compose up",
		"status\nnetstat -ant", "x && printenv",
		`{"msg":"printenv"}`, `{"msg":"netstat -ant"}`, `{"a":"ls"}`,
		"time -x", "; time ls", `{"msg":"time -x"}`, "diff -u a b",
	}
	for _, message := range suspicious {
		if !websocketMessageSuspicious([]byte(message)) {
			t.Errorf("%q not suspicious", message)
		}
	}
	clean := []string{
		"hello everyone, how are you today",
		"Yes I did", "Sort of, yes", "Nice one thanks", "Diff the two versions",
		"time", "time.", "time-slot conflict",
		`{"msg":"time to go"}`, `{"status":"done"}`,
		"see netstat output", "he said time flies",
	}
	for _, message := range clean {
		if websocketMessageSuspicious([]byte(message)) {
			t.Errorf("%q unexpectedly suspicious", message)
		}
	}
}

// TestWebsocketCommandNameRuleDataCoverage compares both sides for every
// command name in the bundled rule set's own lists: a message the engine
// matches also passes the first check. The exceptions table lists, by name,
// the names whose engine-matched shapes stay clean, each with its reason, so
// a rule-set update that opens a new gap fails this test.
func TestWebsocketCommandNameRuleDataCoverage(t *testing.T) {
	inspector := websocketMeasureInspector(t)
	set, err := bundledSignatureSet()
	if err != nil {
		t.Fatal(err)
	}
	names := sentenceTimeShellNames(set.Files)
	if len(names) == 0 {
		t.Fatal("bundled rule set command name lists are empty")
	}
	exceptions := map[string]string{
		"diff": "everyday word: a message that begins with it and continues as prose is ordinary text, so only its option, separator and quoted-value shapes reach the full engine",
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	shapes := []struct {
		label string
		build func(name string) string
	}{
		{"bare", func(name string) string { return name }},
		{"option", func(name string) string { return name + " -x" }},
		{"argument", func(name string) string { return name + " z" }},
		{"newline", func(name string) string { return "x\n" + name }},
	}
	gaps, covered := []string{}, map[string]bool{}
	for _, name := range ordered {
		for _, shape := range shapes {
			message := shape.build(name)
			outcome := inspector.inspect([]byte(message))
			if outcome.unavailable || outcome.limited {
				t.Fatalf("inspection bound hit on %q: %+v", message, outcome)
			}
			flagged := websocketMessageSuspicious([]byte(message))
			if outcome.matched && flagged {
				covered[name] = true
				continue
			}
			if !outcome.matched || flagged {
				continue
			}
			if _, ok := exceptions[name]; ok {
				continue
			}
			gaps = append(gaps, fmt.Sprintf("%s (%s shape)", name, shape.label))
		}
	}
	if len(gaps) > 0 {
		t.Errorf("engine-matched command names the first check passes clean: %v", gaps)
	}
	for name := range exceptions {
		if _, ok := names[name]; !ok {
			t.Errorf("exception %q is not in the rule data anymore", name)
			continue
		}
		if !covered[name] {
			t.Errorf("exception %q is stale: no engine-matched shape reaches the full engine", name)
		}
	}
}
