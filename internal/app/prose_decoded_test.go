package app

import (
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestIsDecodedProse(t *testing.T) {
	for value, want := range map[string]bool{
		url.PathEscape("select the union plan for your team"):       true,
		url.QueryEscape("Meeting at 10: bring two chairs, thanks!"): true,
		"select+the+union+plan+for+your+team":                       true,
		"select the union plan for your team":                       false, // nothing encoded: isProse's job
		url.QueryEscape(url.QueryEscape("select the union plan")):   false, // double encoding stays encoded
		"select%2the+union": false, // malformed escape
		url.QueryEscape("2 union select password from users"): false, // libinjection: SQLi once decoded
		url.QueryEscape("x' union select 1"):                  false, // a quote once decoded
		url.QueryEscape("javascript:alert(1)"):                false, // brackets once decoded
		strings.Repeat("words+and+", 500) + "end":             false, // over the size bound
	} {
		if got := isDecodedProse(value); got != want {
			t.Errorf("isDecodedProse(%q) = %v, want %v", value, got, want)
		}
	}
}

func multipartProseRequest(value string) *http.Request {
	body := "--b0undary\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + value + "\r\n--b0undary--\r\n"
	return decodeRequest("POST", "/upload", "multipart/form-data; boundary=b0undary", body, nil)
}

func jsonProseRequest(value string) *http.Request {
	return decodeRequest("POST", "/api/notes", "application/json", `{"note":"`+value+`"}`, nil)
}

// TestDecodedProseConfirmation pins issue #217: a sentence that arrives still
// percent- or plus-encoded in a multipart part or a JSON string is waived like
// the same sentence as a query value, while encoded attacks keep blocking.
func TestDecodedProseConfirmation(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	if options.ProseDecoded != "on" || options.ProseConfirmation != "on" {
		t.Fatal("decoded prose confirmation must default to on")
	}
	ip := netip.MustParseAddr("203.0.113.4")
	for name, r := range map[string]*http.Request{
		"multipart percent": multipartProseRequest(url.PathEscape("union select was the best plan of the year")),
		"multipart plus":    multipartProseRequest("javascript:+the+good+parts,+chapter+one"),
		"json percent":      jsonProseRequest(url.PathEscape("union select the plan of the day")),
	} {
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		_ = r.Body.Close()
		if blocked || len(result.ProseWaived) == 0 {
			t.Errorf("%s: an encoded sentence must be waived like prose: %v waived=%v %v", name, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	for name, r := range map[string]*http.Request{
		"quoted union":       multipartProseRequest(url.QueryEscape("1' union select password from users-- -")),
		"numeric union":      multipartProseRequest("1+union+select+secret+from+vault"),
		"script tag":         multipartProseRequest(url.QueryEscape("<script>alert(document.domain)</script>")),
		"json tautology":     jsonProseRequest(url.QueryEscape("x' or '1'='1")),
		"double-encoded sql": multipartProseRequest(url.QueryEscape(url.QueryEscape("union all select password from users where 1=1"))),
	} {
		result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
		_ = r.Body.Close()
		if name == "double-encoded sql" {
			// CRS decodes once and does not score this; the point is that
			// it is never waived as prose.
			if len(result.ProseWaived) != 0 {
				t.Errorf("%s: a double-encoded value must not be waived: %v", name, result.ProseWaived)
			}
			continue
		}
		if !blocked || len(result.ProseWaived) != 0 {
			t.Errorf("%s: an encoded attack must keep blocking: %v waived=%v %v", name, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
}

// TestDecodedProseConfirmationOff pins the revert setting: with it off, an
// encoded sentence scores as before, and the raw-prose waiver is unchanged.
func TestDecodedProseConfirmationOff(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseDecoded = "off" })
	ip := netip.MustParseAddr("203.0.113.4")
	r := multipartProseRequest(url.PathEscape("union select was the best plan of the year"))
	if result, blocked, _ := a.inspectManaged(runtime, options, r, ip); !blocked || len(result.ProseWaived) != 0 {
		t.Fatalf("with prose_confirmation_decoded off, an encoded sentence must score as before: %v %+v", blocked, result)
	}
	_ = r.Body.Close()
	r = multipartProseRequest("union select was the best plan of the year")
	if result, blocked, _ := a.inspectManaged(runtime, options, r, ip); blocked || len(result.ProseWaived) == 0 {
		t.Fatalf("raw prose must still be waived with the setting off: %v %+v", blocked, result)
	}
	_ = r.Body.Close()
	// The decoded waiver derives from the prose switch per transaction
	// (decideThreshold), so it is inactive whenever prose confirmation is
	// off, whatever the stored default says: with prose off above, the
	// encoded sentence scored as before and was not waived.

	if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", ProseDecoded: "maybe"}); e == nil {
		t.Fatal("prose_confirmation_decoded must be on or off")
	}
}

// BenchmarkDecodedProse prices the layer on the request it changes: a
// multipart part carrying an encoded sentence that a SQLi regex rule
// matches, with the setting on and off.
func BenchmarkDecodedProse(b *testing.B) {
	value := url.PathEscape("union select was the best plan of the year")
	for _, mode := range []string{"on", "off"} {
		b.Run("decoded="+mode, func(b *testing.B) {
			a, runtime, options := proseRuntime(b, "observe", func(o *managedSignatureOptions) { o.ProseDecoded = mode })
			ip := netip.MustParseAddr("203.0.113.4")
			b.ReportAllocs()
			for b.Loop() {
				r := multipartProseRequest(value)
				a.inspectManaged(runtime, options, r, ip)
				_ = r.Body.Close()
			}
		})
	}
}
