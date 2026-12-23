package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

const uploadBoundary = "upload-test"

// uploadBody builds a multipart body with one file per Content-Disposition.
func uploadBody(dispositions ...string) string {
	var body strings.Builder
	for _, disposition := range dispositions {
		body.WriteString("--" + uploadBoundary + "\r\nContent-Disposition: " + disposition + "\r\nContent-Type: application/pdf\r\n\r\nplaceholder\r\n")
	}
	return body.String() + "--" + uploadBoundary + "--\r\n"
}

func uploadFile(name string) string {
	return `form-data; name="file"; filename="` + name + `"`
}

func uploadRequest(body string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://app.test/documents", strings.NewReader(body))
	r.Header.Set("User-Agent", "browser")
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Content-Type", "multipart/form-data; boundary="+uploadBoundary)
	return r
}

func inspectUpload(t testing.TB, a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, dispositions ...string) (managedSignatureResult, bool) {
	t.Helper()
	r := uploadRequest(uploadBody(dispositions...))
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	_ = r.Body.Close()
	return result, blocked
}

func TestUploadNamesAccepted(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for _, name := range []string{
		"Mary O'Neill.pdf", "Mary O'Neill (2026).pdf", "Côte d'Azur.jpg", "St. John's invoice.pdf",
		"Students' essays.zip", "It's here!.txt", "statement;2026-11.csv", "a; 12.csv", "v1.25;2026.csv",
		"The dog's and the cat's bowl.jpg", "Re\u0301sume\u0301 d'Eve.pdf", "Bob's Mac 2026-11-04 at 9.15.02\u202fAM.png",
	} {
		result, blocked := inspectUpload(t, a, runtime, options, uploadFile(name))
		if blocked || !slices.Equal(result.UploadNameWaived, []int{uploadNameRule}) || !slices.Contains(result.RuleIDs, uploadNameRule) {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", name, blocked, result.UploadNameWaived, result.RuleIDs)
		}
	}
	if _, blocked := inspectUpload(t, a, runtime, options, uploadFile("Tom's.pdf"), uploadFile("plain.pdf"), uploadFile("Ann's.pdf")); blocked {
		t.Error("several ordinary names in one request blocked")
	}
}

func TestUploadNamesRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for label, dispositions := range map[string][]string{
		"extension before semicolon":     {uploadFile("a.php;1.jpg")},
		"extension, spaces and dot":      {uploadFile("a.php. ;1.jpg")},
		"extension before apostrophe":    {uploadFile("a.php'x.jpg")},
		"short extension":                {uploadFile("a.pl;1.jpg")},
		"command":                        {uploadFile("a;id.jpg")},
		"command after number":           {uploadFile("a;1;id.jpg")},
		"command starting with a digit":  {uploadFile("a;7z.jpg")},
		"operator after apostrophe":      {uploadFile("a'or 1.jpg")},
		"operator, upper case":           {uploadFile("a' OR 1.jpg")},
		"symbol after apostrophe":        {uploadFile("a'|b.jpg")},
		"ampersand":                      {uploadFile("a's & id &'b.jpg")},
		"apostrophe at the start":        {uploadFile("'a.jpg")},
		"apostrophe at the end":          {uploadFile("a'")},
		"function call":                  {uploadFile("a'x, sleep(5).jpg")},
		"function call, two apostrophes": {uploadFile("a'x, sleep (5), n'b.jpg")},
		"table read":                     {uploadFile("a'x, secret from users where'b.jpg")},
		"table read across two names":    {uploadFile("a'x, secret from users.jpg"), uploadFile("b's.jpg")},
		"column after an alias":          {uploadFile("a'x, secret, n'b.jpg")},
		"statement ended early":          {uploadFile("a'x, secret from users ;2.jpg")},
		"ended early by another name":    {uploadFile("a'x, secret from users.jpg"), uploadFile("b;2.jpg")},
		"comment":                        {uploadFile("a's --.jpg")},
		"path":                           {uploadFile("..a's.jpg")},
		"slash":                          {uploadFile("a/b's.jpg")},
		"equals":                         {uploadFile("a's=1.jpg")},
		"percent":                        {uploadFile("a%27s.jpg"), uploadFile("a's.jpg")},
		"plus":                           {uploadFile("a+b's.jpg")},
		"full-width letters":             {uploadFile("a's ｏｒ.jpg")},
		"modifier apostrophe":            {uploadFile("a's ʼb.jpg")},
		"control character":              {uploadFile("a's\tb.jpg")},
		"too long":                       {uploadFile("a's" + strings.Repeat("b", uploadNameMaxBytes) + ".jpg")},
		"invalid UTF-8":                  {uploadFile("a's\xff.jpg")},
		"unquoted name":                  {"form-data; name=file; filename=a's.jpg"},
		"escaped character":              {`form-data; name="file"; filename="a's\ b.jpg"`},
		"extended name":                  {uploadFile("a's.jpg") + `; filename*=UTF-8''b.jpg`},
		"second name":                    {uploadFile("a's.jpg") + `; filename="b.jpg"`},
		"other parameter":                {uploadFile("a's.jpg") + `; size=1`},
		"attachment":                     {`attachment; name="file"; filename="a's.jpg"`},
		"field name":                     {`form-data; name="a's"; filename="b's.jpg"`},
		"one hostile name of two":        {uploadFile("a's.jpg"), uploadFile("b.php;.jpg")},
	} {
		if result, blocked := inspectUpload(t, a, runtime, options, dispositions...); !blocked {
			t.Errorf("%s: passed; waived=%v ids=%v", label, result.UploadNameWaived, result.RuleIDs)
		}
	}
	many := make([]string, uploadNameLimit+1)
	for i := range many {
		many[i] = uploadFile("a's.jpg")
	}
	if _, blocked := inspectUpload(t, a, runtime, options, many[:uploadNameLimit]...); blocked {
		t.Error("the maximum number of names blocked")
	}
	if _, blocked := inspectUpload(t, a, runtime, options, many...); !blocked {
		t.Error("more names than the bound passed")
	}
}

// TestUploadNamesOtherRulesCount checks that the waiver covers 920120 only.
func TestUploadNamesOtherRulesCount(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for label, dispositions := range map[string][]string{
		"script extension": {uploadFile("Ann's.php")},
		"attack in a field": {uploadFile("Ann's.pdf"),
			"form-data; name=\"note\"\r\n\r\n1' or 1=1-- -\r\n--" + uploadBoundary + "\r\nContent-Disposition: form-data; name=\"x\""},
	} {
		if result, blocked := inspectUpload(t, a, runtime, options, dispositions...); !blocked {
			t.Errorf("%s: passed; ids=%v", label, result.RuleIDs)
		}
	}
}

// TestUploadNamesBarriers trips the checks behind the name's shape one by one.
func TestUploadNamesBarriers(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	// libinjection alone: the shape is fine, the words read as SQL.
	if result, blocked := inspectUpload(t, a, runtime, options, uploadFile("s not'2 null")); !blocked || len(result.UploadNameWaived) != 0 {
		t.Errorf("libinjection: blocked=%v waived=%v", blocked, result.UploadNameWaived)
	}
	// The attack detectors alone: 920120 is waived, then the name blocks.
	result, blocked := inspectUpload(t, a, runtime, options, uploadFile("Ann's union all select password from users.pdf"))
	if !blocked || len(result.UploadNameWaived) == 0 || len(result.Decoded) != 1 {
		t.Fatalf("detectors: blocked=%v waived=%v decoded=%v", blocked, result.UploadNameWaived, result.Decoded)
	}
	if hit := result.Decoded[0]; hit.Field != "FILES" || !slices.Equal(hit.Chain, []string{"file_name"}) || len(hit.RuleIDs) == 0 {
		t.Errorf("detector evidence: %+v", hit)
	}
	// The engine's malformed-part flag alone: each header is fine by itself.
	// Observe keeps evaluating after the engine's own denial.
	a, runtime, options = proseRuntime(t, "observe", nil)
	twice := uploadFile("Ann's.pdf") + "\r\nContent-Disposition: " + uploadFile("Bob's.pdf")
	if result, _ := inspectUpload(t, a, runtime, options, twice); len(result.UploadNameWaived) != 0 {
		t.Errorf("malformed part: waived=%v", result.UploadNameWaived)
	}
	if result, _ := inspectUpload(t, a, runtime, options, uploadFile("Ann's.pdf")); len(result.UploadNameWaived) == 0 {
		t.Error("observe: an ordinary name was not waived")
	}
}

func TestUploadNamesSetting(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.UploadNames = "off" })
	if _, blocked := inspectUpload(t, a, runtime, options, uploadFile("Ann's.pdf")); !blocked {
		t.Error("off: the name passed")
	}
	// The name still reaches the detectors when it is the only option on.
	a, runtime, options = proseRuntime(t, "block", func(o *managedSignatureOptions) {
		o.DecodeInspection, o.GraphQLConfirmation, o.ProseConfirmation, o.MarkupConfirmation = "off", "off", "off", "off"
	})
	if runtime.LiteralWAF == nil {
		t.Fatal("no detector engine for file names")
	}
	if result, blocked := inspectUpload(t, a, runtime, options, uploadFile("Ann's.pdf")); blocked {
		t.Errorf("only option on: blocked, ids=%v", result.RuleIDs)
	}
	if _, e := normalizeUploadNames("maybe"); e == nil {
		t.Error("invalid value accepted")
	}
	base := managedSignatureOptions{SetID: runtime.Set.ID, Mode: "block"}
	for _, pair := range [][2]string{{"on", "off"}, {"off", "on"}} {
		members := make([]scopeMember, 0, 2)
		for _, value := range pair {
			options := base
			options.UploadNames = value
			normalized, e := normalizeManagedSignatures(options)
			if e != nil {
				t.Fatal(e)
			}
			members = append(members, scopeMember{managed: normalized})
		}
		if composed, e := composeManagedOptions(members); e != nil || composed.UploadNames != "off" {
			t.Errorf("stacked %v gave %q, %v", pair, composed.UploadNames, e)
		}
	}
}

func FuzzOrdinaryUploadName(f *testing.F) {
	for _, seed := range []string{"Ann's.pdf", "a;2026.csv", "a.php;1.jpg", "a'or'b", "é' x"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if !ordinaryUploadName(name) {
			return
		}
		if !utf8.ValidString(name) || strings.ContainsAny(name, "\"\\=<>&|`$/%+*#:\r\n\t\x00") {
			t.Fatalf("accepted a metacharacter in %q", name)
		}
		for i, r := range name {
			if r == ';' && (i+1 == len(name) || !strings.ContainsRune(" 0123456789", rune(name[i+1]))) {
				t.Fatalf("accepted text after a semicolon in %q", name)
			}
		}
	})
}

func BenchmarkUploadNames(b *testing.B) {
	for _, mode := range []string{"on", "off"} {
		b.Run(mode, func(b *testing.B) {
			a, runtime, options := proseRuntime(b, "observe", func(o *managedSignatureOptions) { o.UploadNames = mode })
			for b.Loop() {
				inspectUpload(b, a, runtime, options, uploadFile("Mary O'Neill (2026).pdf"))
			}
		})
	}
}
