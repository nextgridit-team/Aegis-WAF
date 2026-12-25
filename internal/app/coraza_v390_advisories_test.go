package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// Coraza v3.9.0 advisory regressions. Each test sends one request through the
// Aegis inspection path and checks the outcome the published advisory was
// about; the bundled CRS rules or a test rule over the bundled set exercise
// the code the advisory touches.

func advisoryRequest(method, target, contentType, body string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), method, "http://app.test"+target, strings.NewReader(body))
	r.Header.Set("User-Agent", "browser")
	r.Header.Set("Accept", "text/html")
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	return r
}

func inspectAdvisory(t testing.TB, a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, r *http.Request) (managedSignatureResult, bool) {
	t.Helper()
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	if e := r.Body.Close(); e != nil {
		t.Error(e)
	}
	return result, blocked
}

func multipartBody(boundary string, parts ...string) string {
	var out strings.Builder
	for _, part := range parts {
		out.WriteString("--" + boundary + "\r\n" + part + "\r\n")
	}
	out.WriteString("--" + boundary + "--\r\n")
	return out.String()
}

func multipartField(boundary, disposition, content string) *http.Request {
	body := multipartBody(boundary, "Content-Disposition: "+disposition+"\r\n\r\n"+content)
	return advisoryRequest(http.MethodPost, "/upload", "multipart/form-data; boundary="+boundary, body)
}

// TestCorazaV390MultipartAdvisories covers the multipart parsing advisories
// fixed in v3.9.0: a filename*-only part, the upload file limit, ambiguous
// boundaries, quoted names with a backslash, unquoted names with braces or an
// asterisk, and a backslash in a quoted filename.
func TestCorazaV390MultipartAdvisories(t *testing.T) {
	a, runtime, options := packRuntime(t)
	t.Run("filename star only part is inspected", func(t *testing.T) {
		r := multipartField("b7", `form-data; name="q"; filename*=UTF-8''x.txt`, "x' OR '1'='1' -- -")
		if _, blocked := inspectAdvisory(t, a, runtime, options, r); !blocked {
			t.Error("multipart filename*-only part with SQL injection passed")
		}
	})
	t.Run("upload file limit covers file parts", func(t *testing.T) {
		// GHSA-jgq8-436j-7rvc: a flood with a filename on every part was not
		// counted against any limit in v3.8.2. The recommended configuration
		// caps file parts with SecUploadFileLimit (100) and rule 200003
		// refuses the request past it; a body at the limit still passes.
		fileParts := func(n int) string {
			parts := make([]string, 0, n)
			for i := range n {
				parts = append(parts, fmt.Sprintf("Content-Disposition: form-data; name=\"u%d\"; filename=\"%d.txt\"\r\n\r\n1", i, i))
			}
			return multipartBody("b", parts...)
		}
		atLimit := advisoryRequest(http.MethodPost, "/upload", "multipart/form-data; boundary=b", fileParts(100))
		if _, blocked := inspectAdvisory(t, a, runtime, options, atLimit); blocked {
			t.Error("multipart body at the upload file limit was refused")
		}
		overLimit := advisoryRequest(http.MethodPost, "/upload", "multipart/form-data; boundary=b", fileParts(101))
		result, blocked := inspectAdvisory(t, a, runtime, options, overLimit)
		if !blocked || !slices.Contains(result.RuleIDs, 200003) {
			t.Errorf("multipart body past the upload file limit: blocked=%v ids=%v", blocked, result.RuleIDs)
		}
	})
	t.Run("boundary with apostrophe", func(t *testing.T) {
		body := "--''AB\r\nContent-Disposition: form-data; name=\"x\"; filename=\"a.txt\"\r\n\r\n" +
			"--AB\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n<script>alert(1)</script>\r\n--AB--\r\n\r\n--''AB--\r\n"
		r := advisoryRequest(http.MethodPost, "/upload", "multipart/form-data; boundary=''AB", body)
		if _, blocked := inspectAdvisory(t, a, runtime, options, r); !blocked {
			t.Error("multipart boundary with an apostrophe passed")
		}
	})
	t.Run("backslash in quoted part name", func(t *testing.T) {
		// Inert content, so the strict parse error of the malformed quoted
		// name (MULTIPART_STRICT_ERROR, rule 200003) is the only refusal.
		r := multipartField("b", `form-data; name="i\d"`, "x")
		result, blocked := inspectAdvisory(t, a, runtime, options, r)
		if !blocked || !slices.Contains(result.RuleIDs, 200003) {
			t.Errorf("quoted multipart part name with a backslash: blocked=%v ids=%v", blocked, result.RuleIDs)
		}
	})
	t.Run("braces or asterisk in unquoted name", func(t *testing.T) {
		for _, disposition := range []string{
			`form-data; name="f"; filename={x}`,
			`form-data; name="f"; filename=shell.php*.txt`,
		} {
			r := multipartField("b", disposition, "<?php echo 1; ?>")
			if _, blocked := inspectAdvisory(t, a, runtime, options, r); !blocked {
				t.Errorf("%s passed", disposition)
			}
		}
	})
	t.Run("backslash in quoted filename", func(t *testing.T) {
		// Inert content: the advisory is that the backslash hid the stored
		// extension, so the test requires the PHP upload rule (933110) to
		// match the unescaped file name.
		r := multipartField("b", `form-data; name="f"; filename="shell.p\hp"`, "x")
		result, blocked := inspectAdvisory(t, a, runtime, options, r)
		if !blocked || !slices.Contains(result.RuleIDs, 933110) {
			t.Errorf("quoted filename with backslash did not reach rule 933110: blocked=%v ids=%v", blocked, result.RuleIDs)
		}
	})
}

// TestCorazaV390KeyedUploadTarget checks the uploaded-file collections are
// keyed by form field name (GHSA-5vmv-4mmm-v8qh). No bundled rule uses a keyed
// target, so the test adds one over the bundled set. The rule id 958001 lies
// in the CRS range the result reports (bundled CRS 4.30.0 has no such rule),
// so the match is visible in RuleIDs, and the part content is inert so only
// the seeded rule can raise the score.
func TestCorazaV390KeyedUploadTarget(t *testing.T) {
	rule := advisoryScoreRule(958001, "FILES:upload", `@rx \.txt$`, "", "test keyed upload target")
	a, runtime, options := advisoryRuntime(t, map[string]string{"REQUEST-905-ADVISORY.conf": rule})
	r := multipartField("b", `form-data; name="upload"; filename="notes.txt"`, "x")
	result, blocked := inspectAdvisory(t, a, runtime, options, r)
	if !blocked || !slices.Contains(result.RuleIDs, 958001) {
		t.Errorf("keyed FILES:upload target did not match the uploaded file: blocked=%v ids=%v", blocked, result.RuleIDs)
	}
}

// TestCorazaV390JSONEmptyContainer checks a JSON key whose value is an empty
// object still reaches ARGS_NAMES, where CRS 942290 reads it.
func TestCorazaV390JSONEmptyContainer(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", nil)
	for _, body := range []string{`{"$gt":{}}`, `{"filter":{"$gt":[]}}`} {
		r := advisoryRequest(http.MethodPost, "/api/find", "application/json", body)
		if _, blocked := inspectAdvisory(t, a, runtime, options, r); !blocked {
			t.Errorf("JSON empty container key in %s passed", body)
		}
	}
}

// TestCorazaV390XMLArgumentLimit checks the engine XML body processor counts
// its values against SecArgumentsLimit when the Aegis XML reader is off, so a
// document of many small elements is bounded instead of exhausting memory.
func TestCorazaV390XMLArgumentLimit(t *testing.T) {
	a, runtime, options := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.XMLMediaTypes = "off" })
	var body strings.Builder
	body.WriteString("<root>")
	for range 1001 {
		body.WriteString("<n>x</n>")
	}
	body.WriteString("</root>")
	r := advisoryRequest(http.MethodPost, "/api/xml", "application/xml", body.String())
	if _, blocked := inspectAdvisory(t, a, runtime, options, r); !blocked {
		t.Error("XML body past SecArgumentsLimit passed")
	}
}

// advisoryRuntime compiles the bundled set with one or more extra SecLang
// files for an advisory regression that no bundled rule exercises.
func advisoryRuntime(t *testing.T, rules map[string]string) (*App, *managedSignatureRuntime, managedSignatureOptions) {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	files := signatureFS{}
	for name, content := range set.Files {
		files[name] = content
	}
	for name, content := range rules {
		files["@owasp_crs/"+name] = []byte(content)
	}
	options := managedSignatureOptions{SetID: "advisory-test", Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	runtime, options, e := compileManagedSignatures(signatureSet{ID: "advisory-test", Name: "Advisory test", Version: set.Version, Files: files}, options)
	if e != nil {
		t.Fatalf("compile advisory rules: %v", e)
	}
	t.Cleanup(func() { closeManagedRuntime(runtime) })
	return &App{managedSlots: make(chan struct{}, 64)}, runtime, options
}

func advisoryScoreRule(id int, target, operator, actions, msg string) string {
	actionList := "t:none"
	if actions != "" {
		actionList += "," + actions
	}
	return fmt.Sprintf(`SecRule %s "%s" "id:%d,phase:2,pass,%s,severity:'CRITICAL',msg:'%s',tag:'attack-class/test',setvar:tx.inbound_anomaly_score_pl1=+%%{tx.critical_anomaly_score}"`,
		target, operator, id, actionList, msg)
}

// TestCorazaV390OperatorAndTransformAdvisories covers the operator and
// transformation fixes that need a rule using the affected feature: the hex
// notation in phrase files and @strmatch, both base64 decoders over stray
// bytes, jsDecode over padded and backslash-a escapes, and htmlEntityDecode
// under multiMatch.
func TestCorazaV390OperatorAndTransformAdvisories(t *testing.T) {
	pm := advisoryScoreRule(990201, "ARGS", "@pmFromFile advisory-hex.data", "", "hex phrase")
	strmatch := advisoryScoreRule(990202, "ARGS", "@strmatch |3c|sm", "", "hex strmatch")
	base64Ext := advisoryScoreRule(990203, "ARGS", "@rx alert", "t:base64DecodeExt", "base64DecodeExt stray equals")
	// The marker qz7mark is inert: no bundled rule reads it, so only the
	// stray-byte decode decides the outcome.
	base64 := advisoryScoreRule(990204, "ARGS", "@rx qz7mark", "t:base64Decode", "base64Decode stray byte")
	js := advisoryScoreRule(990205, "ARGS", "@rx alert", "t:jsDecode", "jsDecode escapes")
	// &acE; decodes to U+223E U+0333, which is text no rule reads and the same
	// byte length as the raw value; v3.8.2 compared lengths and skipped the
	// decoded candidate under multiMatch.
	entity := advisoryScoreRule(990206, "ARGS", `@rx \x{223e}`, "t:htmlEntityDecode,multiMatch", "htmlEntityDecode multiMatch")
	a, runtime, options := advisoryRuntime(t, map[string]string{
		"REQUEST-905-ADVISORY.conf": strings.Join([]string{pm, strmatch, base64Ext, base64, js, entity}, "\n"),
		"advisory-hex.data":         "|3c|pm\n",
	})
	cases := map[string]string{
		"hex phrase":             "q=" + url.QueryEscape("<pm"),
		"hex strmatch":           "q=" + url.QueryEscape("<sm"),
		"base64DecodeExt equal":  "q=" + url.QueryEscape("="+b64("alert(1)")),
		"base64Decode stray":     "q=" + url.QueryEscape("!"+b64("qz7mark")),
		"jsDecode long escape":   "q=" + url.QueryEscape(`\u{00000061}lert`),
		"jsDecode backslash a":   "q=" + url.QueryEscape(`\alert`),
		"htmlEntityDecode equal": "q=" + url.QueryEscape("&acE;"),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			r := advisoryRequest(http.MethodPost, "/api/q", "application/x-www-form-urlencoded", body)
			if _, blocked := inspectAdvisory(t, a, runtime, options, r); !blocked {
				t.Errorf("%s passed", name)
			}
		})
	}
}

// TestCorazaV390LineAnchorRule checks a detection pack rule whose boundary
// used a per-line end anchor keeps matching before a line break after the
// upgrade; the UNC path rule now carries (?m) for that.
func TestCorazaV390LineAnchorRule(t *testing.T) {
	a, runtime, options := packRuntime(t)
	value := `\\host\c$` + "\nnext"
	r := proseRequest(http.MethodPost, "/notes", "q="+url.QueryEscape(value))
	result, blocked := inspectAdvisory(t, a, runtime, options, r)
	if !blocked || !slices.Contains(result.RuleIDs, 600060) {
		t.Errorf("UNC path before a line break: blocked=%v ids=%v", blocked, result.RuleIDs)
	}
}

// TestCorazaV390ServerNameNormalised checks a host-scoped rule still matches
// when a client varies the Host header case, port and trailing dot. Aegis
// already normalises the host before SetServerName; v3.9.0 makes the engine
// do the same for every integration.
func TestCorazaV390ServerNameNormalised(t *testing.T) {
	rule := advisoryScoreRule(990301, "SERVER_NAME", "@streq example.com", "", "host scoped")
	a, runtime, options := advisoryRuntime(t, map[string]string{"REQUEST-905-ADVISORY.conf": rule})
	r := advisoryRequest(http.MethodGet, "/", "", "")
	r.Host = "EXAMPLE.COM:8080."
	if _, blocked := inspectAdvisory(t, a, runtime, options, r); !blocked {
		t.Error("host-scoped rule did not match a mixed-case Host with port and trailing dot")
	}
}
