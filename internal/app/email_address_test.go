package app

import (
	"encoding/json"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
)

// emailAddresses are ordinary complete e-mail addresses whose dot-names the
// file list of rule 930120 holds.
var emailAddresses = []string{
	"miss.boto@gmail.com",
	"anna.bashrc@example.org",
	"dana.htaccess@example.com",
	"dev.envrc@example.net",
	"build.gitignore@example.com",
	"ops.gitconfig@example.com",
	"ci.dockerignore@example.co.uk",
	"logs.htpasswd@example.com",
	"J.Doe_1-2@Example.COM",
	"a@b.co",
	"x.y.z@sub.example.com",
}

func TestEmailAddressShape(t *testing.T) {
	t.Parallel()
	atLocal := "a" + strings.Repeat("b", emailLocalMaxBytes-1) + "@example.com"
	overLocal := "a" + strings.Repeat("b", emailLocalMaxBytes) + "@example.com"
	atLabel := "a@" + strings.Repeat("b", emailLabelMaxBytes) + ".com"
	overLabel := "a@" + strings.Repeat("b", emailLabelMaxBytes+1) + ".com"
	atTotal := "a@" + strings.Repeat("b", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("b", 60)
	overTotal := atTotal + "b"
	for _, value := range emailAddresses {
		if !isEmailAddress(value) {
			t.Errorf("rejected a complete e-mail address: %q", value)
		}
	}
	if len(atLocal) != emailLocalMaxBytes+12 || len(overLocal) != emailLocalMaxBytes+13 {
		t.Fatalf("local-part bound cases have lengths %d and %d", len(atLocal), len(overLocal))
	}
	if len(atLabel) != emailLabelMaxBytes+6 || len(overLabel) != emailLabelMaxBytes+7 {
		t.Fatalf("label bound cases have lengths %d and %d", len(atLabel), len(overLabel))
	}
	if len(atTotal) != emailAddressMaxBytes || len(overTotal) != emailAddressMaxBytes+1 {
		t.Fatalf("total bound cases have lengths %d and %d", len(atTotal), len(overTotal))
	}
	for name, test := range map[string]struct {
		value string
		want  bool
	}{
		"local at bound":     {atLocal, true},
		"local over bound":   {overLocal, false},
		"label at bound":     {atLabel, true},
		"label over bound":   {overLabel, false},
		"total at bound":     {atTotal, true},
		"total over bound":   {overTotal, false},
		"empty local":        {"@example.com", false},
		"empty domain":       {"miss.boto@", false},
		"no at sign":         {"miss.boto.gmail.com", false},
		"two at signs":       {"miss.boto@gmail.com@example.org", false},
		"leading local dot":  {".boto@gmail.com", false},
		"trailing local dot": {"miss.boto.@gmail.com", false},
		"double local dot":   {"miss..boto@gmail.com", false},
		"single label":       {"miss.boto@localhost", false},
		"numeric top label":  {"miss.boto@127.0.0.1", false},
		"one-letter top":     {"miss.boto@gmail.c", false},
		"leading dash label": {"miss.boto@-gmail.com", false},
		"trailing dash":      {"miss.boto@gmail-.com", false},
		"empty label":        {"miss.boto@gmail..com", false},
		"trailing dot":       {"miss.boto@gmail.com.", false},
		"slash":              {"miss.boto@gmail.com/etc/passwd", false},
		"backslash":          {"miss.boto@gmail.com\\..\\etc", false},
		"space":              {"miss.boto@gmail.com .bashrc", false},
		"newline":            {"miss.boto@gmail.com\n.bashrc", false},
		"semicolon":          {"miss.boto@gmail.com;cat", false},
		"quote":              {"\"miss.boto@gmail.com\"", false},
		"plus":               {"miss.boto+tag@gmail.com", false},
		"percent":            {"miss.boto%40gmail.com", false},
		"colon port":         {"miss.boto@gmail.com:80", false},
		"NUL":                {"miss.boto@gmail.com\x00", false},
		"control":            {"miss.boto@gmail.com\x7f", false},
		"non-ASCII":          {"míss.boto@gmail.com", false},
		"fullwidth":          {"miss．boto@gmail.com", false},
		"file name":          {".boto", false},
		"path":               {"../.boto", false},
		"empty":              {"", false},
	} {
		if got := isEmailAddress(test.value); got != test.want {
			t.Errorf("%s: isEmailAddress(%.60q) = %v, want %v", name, test.value, got, test.want)
		}
	}
}

func TestOnlyEmailAddresses(t *testing.T) {
	t.Parallel()
	email := "miss.boto@gmail.com"
	for name, test := range map[string]struct {
		values []string
		got    bool
	}{
		"one address":        {[]string{email}, true},
		"two addresses":      {[]string{email, "anna.bashrc@example.org"}, true},
		"no value":           {nil, false},
		"empty value":        {[]string{email, ""}, false},
		"address and path":   {[]string{email, "../.boto"}, false},
		"path then address":  {[]string{"../.boto", email}, false},
		"address and name":   {[]string{email, ".bashrc"}, false},
		"address and file":   {[]string{email, "web.config"}, false},
		"address and text":   {[]string{email, "please read /etc/passwd"}, false},
		"two malformed only": {[]string{"miss..boto@gmail.com"}, false},
	} {
		if got := onlyEmailAddresses(test.values, email); got != test.got {
			t.Errorf("%s: onlyEmailAddresses(%q) = %v, want %v", name, test.values, got, test.got)
		}
	}
	if onlyEmailAddresses([]string{email}, "../.boto") {
		t.Error("a matched value that is not an e-mail address was confirmed")
	}
}

func TestEmailAddressPassesWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, r := range map[string]func() (string, string, string){
		"query": func() (string, string, string) {
			return "/account?email=" + url.QueryEscape("miss.boto@gmail.com"), "", ""
		},
		"form": func() (string, string, string) {
			return "/account", "email=" + url.QueryEscape("miss.boto@gmail.com"), ""
		},
		"json": func() (string, string, string) {
			return "/api/profile", `{"email":"miss.boto@gmail.com"}`, "application/json"
		},
		"header": func() (string, string, string) { return "/documents", "", "" },
	} {
		t.Run(name, func(t *testing.T) {
			target, body, contentType := r()
			req := proseRequest("GET", target, "")
			if body != "" {
				req = proseRequest("POST", target, body)
			}
			if contentType != "" {
				req.Header.Set("Content-Type", contentType)
			}
			if name == "header" {
				req.Header.Set("X-Filename", "miss.boto@gmail.com")
			}
			result, blocked := markupInspect(a, runtime, options, req)
			if blocked {
				t.Fatalf("%s: blocked: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
			}
			if !slices.Contains(result.RuleIDs, fileNameRule) || !slices.Contains(result.ProseWaived, fileNameRule) {
				t.Fatalf("%s: 930120 not reported and waived with evidence: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
			}
			if !slices.Contains(managedResultSignals(result), "prose_unconfirmed") {
				t.Errorf("%s: prose_unconfirmed signal missing: %v", name, managedResultSignals(result))
			}
		})
	}
	off, offRuntime, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	req := proseRequest("GET", "/account?email="+url.QueryEscape("miss.boto@gmail.com"), "")
	if result, blocked := markupInspect(off, offRuntime, offOptions, req); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func TestEmailAddressLookAlikesStayBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	email := url.QueryEscape("miss.boto@gmail.com")
	for name, target := range map[string]string{
		"path behind address": "/files?email=" + email + "/../../etc/passwd",
		"word behind address": "/files?email=" + email + "%20.bashrc",
		"semicolon behind":    "/files?email=" + email + "%3Bcat%20/etc/passwd",
		"backslash behind":    "/files?email=" + email + "%5C..%5Cetc%5Cpasswd",
		"line break behind":   "/files?email=" + email + "%0A.bashrc",
		"leading dot":         "/files?email=" + url.QueryEscape(".boto@gmail.com"),
		"two at signs":        "/files?email=" + email + "@example.org",
		"trailing dot":        "/files?email=" + email + ".",
		"quoted address":      "/files?email=" + url.QueryEscape(`"miss.boto@gmail.com"`),
		"encoded at sign":     "/files?email=" + url.QueryEscape("miss.boto%40gmail.com"),
		"repeated value":      "/files?email=" + email + "&email=" + url.QueryEscape(".bashrc"),
		"argument name":       "/files?miss.boto=1",
		"file name":           "/files?name=../.boto",
		"absolute path":       "/files?name=/etc/.bashrc",
	} {
		result, blocked := markupInspect(a, runtime, options, proseRequest("GET", target, ""))
		if !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
		}
		if slices.Contains(result.ProseWaived, fileNameRule) {
			t.Errorf("%s: 930120 waived: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
		}
	}
	// Another rule's weight is never left out beside a confirmed address.
	for name, target := range map[string]string{
		"address beside script":  "/files?email=" + email + "&q=" + url.QueryEscape("<script>alert(1)</script>"),
		"address beside command": "/files?email=" + email + "&cmd=" + url.QueryEscape("cat /etc/passwd"),
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("GET", target, "")); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
		}
	}
	cookie := proseRequest("GET", "/files", "")
	cookie.Header.Set("Cookie", "email=miss.boto@gmail.com")
	if result, blocked := markupInspect(a, runtime, options, cookie); !blocked || slices.Contains(result.ProseWaived, fileNameRule) {
		t.Errorf("cookie: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
	header := proseRequest("GET", "/files", "")
	header.Header.Set("X-Filename", "../.boto")
	if result, blocked := markupInspect(a, runtime, options, header); !blocked || slices.Contains(result.ProseWaived, fileNameRule) {
		t.Errorf("path header: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

// TestEmailAddressHeldOutSet replays the recorded email-addresses set: every
// attack stays blocked and every benign address passes.
func TestEmailAddressHeldOutSet(t *testing.T) {
	raw, e := os.ReadFile("../../tests/efficacy/heldout/email-addresses/cases.json")
	if e != nil {
		t.Fatal(e)
	}
	var document struct {
		Cases []map[string]any `json:"cases"`
	}
	if e := json.Unmarshal(raw, &document); e != nil {
		t.Fatal(e)
	}
	a, runtime, options := packRuntime(t)
	attacks, benign := 0, 0
	for _, testCase := range document.Cases {
		verdict := inspectHeldOutCase(t, a, runtime, options, testCase)
		id := testCaseString(testCase, "id")
		if testCaseString(testCase, "expect") == "block" {
			attacks++
			if !verdict.blocked {
				t.Errorf("%s: the engine did not block the recorded attack (rules %v)", id, verdict.ruleIDs)
			}
			continue
		}
		benign++
		if verdict.blocked {
			t.Errorf("%s: a benign address was blocked (rules %v)", id, verdict.ruleIDs)
		}
	}
	if attacks != 16 || benign != 11 {
		t.Errorf("held-out set changed: %d attacks, %d benign", attacks, benign)
	}
}

func FuzzEmailAddress(f *testing.F) {
	for _, seed := range []string{"miss.boto@gmail.com", "a@b.co", ".boto@gmail.com", "a@b", "a@b..c", "a b@c.com"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if !isEmailAddress(value) {
			return
		}
		if len(value) < 3 || len(value) > emailAddressMaxBytes || strings.Count(value, "@") != 1 {
			t.Errorf("confirmed %q", value)
		}
		for i := 0; i < len(value); i++ {
			c := value[i]
			if c >= 0x80 || c <= 0x20 || c == 0x7f || strings.IndexByte("()<>[]\\,;:\"/%'`", c) >= 0 {
				t.Errorf("confirmed %q with byte %q", value, c)
			}
		}
		for _, attack := range []string{value + "/../.boto", value + " .bashrc", value + ";cat /etc/passwd", "../" + value, value + "\x00", value + "@example.org"} {
			if isEmailAddress(attack) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkEmailAddress(b *testing.B) {
	longest := "a@" + strings.Repeat("bc.", 60) + "example.com"
	for name, value := range map[string]string{
		"short":     "miss.boto@gmail.com",
		"longest":   longest,
		"over":      longest + "x.com",
		"malformed": "miss.boto@gmail.com/../../etc/passwd",
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				isEmailAddress(value)
			}
		})
	}
}
