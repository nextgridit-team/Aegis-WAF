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

func TestEnginePowerShellEncodedBoundary(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	var ruleFile string
	for name, data := range set.Files {
		if strings.HasSuffix(name, ".conf") && strings.Contains(string(data), "id:932120,") {
			ruleFile = name
			break
		}
	}
	if ruleFile == "" {
		t.Fatal("bundled 932120 file not found")
	}
	original := append([]byte{}, set.Files[ruleFile]...)
	patchedFiles := engineSignatureFiles(set.Files)
	if bytes.Equal(original, patchedFiles[ruleFile]) {
		t.Fatal("inline 932120 rule boundary was not patched in the compiled engine view")
	}
	if !bytes.Equal(original, set.Files[ruleFile]) {
		t.Fatal("stored signature set bytes were modified")
	}
	legacyFiles := signatureFS{"@owasp_crs/REQUEST-932-APPLICATION-ATTACK-RCE.conf": []byte("SecRule ARGS \"@pmFromFile windows-powershell-commands.data\" \"id:932120,phase:2,block\"\n")}
	legacyPatched := engineSignatureFiles(legacyFiles)
	for name, data := range legacyFiles {
		if !bytes.Equal(data, legacyPatched[name]) {
			t.Fatalf("legacy set file changed by engine patch: %s", name)
		}
	}

	a, runtime, options := packRuntime(t)
	for _, body := range []string{
		"title=Note&text=127.0.0.1%250apowershell%20whoami",
		"title=Note&text=127.0.0.1%25250apowershell%20whoami",
		"title=Note&text=hello%2520powershell%20whoami",
		"title=Note&text=127.0.0.1\\x0apowershell%20whoami",
		"title=Note&text=127.0.0.1%5cx0apowershell%20whoami",
		"title=Note&text=%7B%22id%22%3A%207%2C%20%22text%22%3A%20%22report%5Cnpowershell%20-enc%20SQBFAFgA%22%7D",
		"title=Note&text=%7B%22id%22%3A%207%2C%20%22text%22%3A%20%22report%5Crpowershell%20-enc%20SQBFAFgA%22%7D",
		"title=Note&text=%7B%22id%22%3A%207%2C%20%22text%22%3A%20%22report%5Ctpowershell%20-enc%20SQBFAFgA%22%7D",
	} {
		requirePowerShellBlocked(t, a, runtime, options, postRequest("application/x-www-form-urlencoded", body))
	}
	requirePowerShellBlocked(t, a, runtime, options, postRequest("application/json", `{"title":"Note","text":"127.0.0.1\\x0apowershell whoami"}`))
}

func postRequest(contentType, body string) *http.Request {
	request := httptest.NewRequestWithContext(context.Background(), "POST", "http://app.test/tickets/new", strings.NewReader(body))
	request.Header.Set("Content-Type", contentType)
	return request
}

func requirePowerShellBlocked(t *testing.T, a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, request *http.Request) {
	t.Helper()
	result, blocked, _ := a.inspectManaged(runtime, options, request, netip.MustParseAddr("203.0.113.4"))
	if !blocked {
		t.Fatalf("encoded PowerShell command passed: ids=%v waived=%v", result.RuleIDs, result.ProseWaived)
	}
	for _, id := range result.RuleIDs {
		if id == powershellRule {
			return
		}
	}
	t.Fatalf("encoded PowerShell command was not attributed to 932120: ids=%v", result.RuleIDs)
}
