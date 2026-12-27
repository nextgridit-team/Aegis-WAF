package app

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestEngineCommandWordContinuation(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	var ruleFile string
	for name, data := range set.Files {
		if strings.HasSuffix(name, ".conf") && strings.Contains(string(data), "id:932235,") {
			ruleFile = name
			break
		}
	}
	if ruleFile == "" {
		t.Fatal("bundled 932235 file not found")
	}
	original := append([]byte{}, set.Files[ruleFile]...)
	patchedFiles := engineSignatureFiles(set.Files)
	if bytes.Equal(original, patchedFiles[ruleFile]) {
		t.Fatal("the word continuation of the command rules was not restored in the compiled engine view")
	}
	if !bytes.Equal(original, set.Files[ruleFile]) {
		t.Fatal("stored signature set bytes were modified")
	}
	if bytes.Contains(patchedFiles[ruleFile], []byte(commandWordContinuation)) {
		t.Fatal("the narrowed continuation is still present in the compiled engine view")
	}
	legacyFiles := signatureFS{"@owasp_crs/REQUEST-932-APPLICATION-ATTACK-RCE.conf": []byte("SecRule ARGS \"@rx (?:x)\" \"id:932235,phase:2,block\"\n")}
	legacyPatched := engineSignatureFiles(legacyFiles)
	for name, data := range legacyFiles {
		if !bytes.Equal(data, legacyPatched[name]) {
			t.Fatalf("legacy set file changed by engine patch: %s", name)
		}
	}

	a, runtime, options := packRuntime(t)
	for _, body := range []string{
		"note=x&text=time+su+whoami",
		"note=x&text=time+su+-c+whoami",
		"note=x&text=x%3B+time+su+-c+whoami",
		"note=x&text=x+%7C+watch+cat+passwd",
		"note=x&text=command+su+whoami",
		"note=x&text=eval+su+whoami",
	} {
		requireStarterWordCommandsBlocked(t, a, runtime, options, formURLEncodedRequest(body))
	}
	if result, blocked, _ := a.inspectManaged(runtime, options, formURLEncodedRequest("note=x&text=Part+time,+free+tools,+work+outdoors."), netip.MustParseAddr("203.0.113.4")); blocked {
		t.Fatalf("ordinary sentence refused: ids=%v waived=%v", result.RuleIDs, result.ProseWaived)
	}
}

func formURLEncodedRequest(body string) *http.Request {
	request := httptest.NewRequestWithContext(context.Background(), "POST", "http://app.test/notes/new", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return request
}

func requireStarterWordCommandsBlocked(t *testing.T, a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, request *http.Request) {
	t.Helper()
	result, blocked, _ := a.inspectManaged(runtime, options, request, netip.MustParseAddr("203.0.113.4"))
	if !blocked {
		t.Fatalf("value with a command after a starter word passed: ids=%v waived=%v", result.RuleIDs, result.ProseWaived)
	}
	for _, id := range result.RuleIDs {
		if id == unixShortCommandRule || id == unixCommandRule || id == unixDirectCommandRule || id == 932260 || id == 932340 {
			return
		}
	}
	t.Fatalf("value was not attributed to a Unix command rule: ids=%v", result.RuleIDs)
}
