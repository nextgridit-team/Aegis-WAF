package app

import (
	"bytes"
	"context"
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
		"title=Note&text=hello%2520powershell%20whoami",
	} {
		request := httptest.NewRequestWithContext(context.Background(), "POST", "http://app.test/tickets/new", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		result, blocked, _ := a.inspectManaged(runtime, options, request, netip.MustParseAddr("203.0.113.4"))
		if !blocked {
			t.Fatalf("encoded PowerShell command passed: body=%q ids=%v waived=%v", body, result.RuleIDs, result.ProseWaived)
		}
		found := false
		for _, id := range result.RuleIDs {
			if id == powershellRule {
				found = true
			}
		}
		if !found {
			t.Fatalf("encoded PowerShell command was not attributed to 932120: body=%q ids=%v", body, result.RuleIDs)
		}
	}
}
