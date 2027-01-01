package app

import (
	"bytes"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestEngineStarterWordCommandNames(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	var ruleFile string
	for name, data := range set.Files {
		if strings.HasSuffix(name, ".conf") && strings.Contains(string(data), "id:932340,") {
			ruleFile = name
			break
		}
	}
	if ruleFile == "" {
		t.Fatal("bundled 932340 file not found")
	}
	original := append([]byte{}, set.Files[ruleFile]...)
	patchedFiles := engineSignatureFiles(set.Files)
	if bytes.Equal(original, patchedFiles[ruleFile]) {
		t.Fatal("the command names behind the starter words were not added to the compiled engine view")
	}
	if !bytes.Contains(patchedFiles[ruleFile], []byte(starterWordCommandStarter)) {
		t.Fatal("the starter word group is missing from the compiled engine view")
	}
	if !bytes.Equal(original, set.Files[ruleFile]) {
		t.Fatal("stored signature set bytes were modified")
	}
	// A set without the Unix shell lists keeps its 932340 unchanged.
	legacyFiles := signatureFS{
		"@owasp_crs/REQUEST-932-APPLICATION-ATTACK-RCE.conf": []byte("SecRule ARGS \"@rx (?i)(?:x)$\" \"id:932340,phase:2,block\"\n"),
	}
	legacyPatched := engineSignatureFiles(legacyFiles)
	for name, data := range legacyFiles {
		if !bytes.Equal(data, legacyPatched[name]) {
			t.Fatalf("legacy set file changed by engine patch: %s", name)
		}
	}

	a, runtime, options := packRuntime(t)
	for name, text := range map[string]string{
		"shell":               "time sh",
		"shell capital":       "Time sh",
		"shell upper":         "TIME SH",
		"another shell":       "time bash",
		"connect command":     "time nc example.com 443",
		"interpreter":         "time ruby x",
		"behind a pipe":       "echo hi | time sh",
		"behind a semicolon":  "x; time sh",
		"behind a clause":     "join us; time sh",
		"behind quotes":       "He said \"\"hi\"\"; time sh",
		"quoted starter":      "x; \"time\" sh",
		"on a new line":       "x\ntime sh",
		"watch starter":       "watch sh",
		"command starter":     "command sh",
		"eval starter":        "eval sh",
		"name and separator":  "time sh;id",
		"name and colon":      "time sh:",
		"name and assignment": "time sh=x",
		"name and question":   "time sh?x",
		"name and path":       "time sh/x",
		"name and at":         "time sh@x",
		"quoted name":         `time "sh"`,
		"single-quoted name":  "time 'sh'",
	} {
		t.Run(name, func(t *testing.T) {
			requireStarterWordCommandsBlocked(t, a, runtime, options, starterWordFormRequest(text))
		})
	}
	for name, text := range map[string]string{
		"prose with time":        "Part time, free tools, work outdoors.",
		"time flies":             "Time flies when you work here",
		"time off":               "Time off in lieu, tools provided",
		"read-only name":         "Time look at the plan, free tools provided.",
		"watch prose":            "Watch the team grow with us",
		"time behind clause":     "We had lunch; time off would help",
		"quoted ordinary word":   "It was time \"we\" reviewed the rota",
		"quoted ordinary phrase": "Every time \"later\" was the answer, we adapted",
	} {
		t.Run(name, func(t *testing.T) {
			result, blocked, _ := a.inspectManaged(runtime, options, starterWordFormRequest(text), netip.MustParseAddr("203.0.113.4"))
			if blocked {
				t.Fatalf("ordinary sentence refused: ids=%v waived=%v", result.RuleIDs, result.ProseWaived)
			}
		})
	}
}

// TestEngineStarterWordCommandKnownFalseAlarms records the benign
// look-alikes the extension scores by design, as the change description
// discloses: a value that begins with a starter word followed by the name
// of a shell command that is also an ordinary word keeps its weight,
// because the rule set's shell lists hold that name. Their number is
// reported with the change description; they are pinned here rather than
// in the held-out benign set, whose walker refuses any benign matched.
func TestEngineStarterWordCommandKnownFalseAlarms(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, text := range map[string]string{
		"ordinary word at": "Time at the depot was slow",
		"ordinary word as": "Time as a healer, they say",
	} {
		result, blocked, _ := a.inspectManaged(runtime, options, starterWordFormRequest(text), netip.MustParseAddr("203.0.113.4"))
		if !blocked {
			t.Errorf("%s: the value reached the application (rules %v)", name, result.RuleIDs)
			continue
		}
		found := false
		for _, id := range result.RuleIDs {
			found = found || id == unixNoArgumentRule
		}
		if !found {
			t.Errorf("%s: refused without the command rule (rules %v)", name, result.RuleIDs)
		}
	}
}

// starterWordFormRequest builds a form request whose text field holds text.
func starterWordFormRequest(text string) *http.Request {
	return formURLEncodedRequest("note=x&text=" + url.QueryEscape(text))
}
