package app

import (
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// Ordinary HTML and XHTML saves whose joined element text matches an attack
// rule are allowed: the joined text is judged by its own text with the same
// confirmations a plain argument gets. A request refused here again fails
// the test.
func TestJoinedElementTextKeepsOrdinarySavesAllowed(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	form := func(target, value string) *http.Request {
		return decodeRequest(http.MethodPost, target, "application/x-www-form-urlencoded", "content="+url.QueryEscape(value), nil)
	}
	cases := []struct {
		name    string
		request *http.Request
		chain   string
	}{
		{
			name: "json link with two parameters",
			request: decodeRequest(http.MethodPost, "/api/posts", "application/json",
				`{"text": "<p>New: <a href=\"https://shop.example.com/new?utm_source=post&amp;utm_medium=mail\" target=\"_blank\">see the list</a></p>"}`, nil),
			chain: xmlJoinedTextChain,
		},
		{
			name: "json link with several parameters",
			request: decodeRequest(http.MethodPost, "/api/posts", "application/json",
				`{"text": "<p>See <a href=\"https://shop.example.com/new?utm_source=post&amp;utm_medium=mail&amp;utm_campaign=spring&amp;ref=home\">the list</a></p>"}`, nil),
			chain: xmlJoinedTextChain,
		},
		{
			name:    "form entity words",
			request: form("/pages/save", `<p><strong>Print &amp; post:</strong> we print &amp; post your letters.</p>`),
			chain:   xmlJoinedTextChain,
		},
		{
			name:    "form entity word between words",
			request: form("/pages/save", `<p>Orders: we print &amp; post your letters.</p>`),
			chain:   xmlJoinedTextChain,
		},
		{
			name:    "form split post word",
			request: form("/pages/save", `<p>we print &amp; p<b>ost</b> your letters.</p>`),
			chain:   xmlJoinedTextChain,
		},
		{
			name:    "multipart post save",
			request: multipartFormRequest(t, "/cms", [][2]string{{"html", `<p>we talk &amp; slee<b>p</b> deeply tonight</p>`}}),
			chain:   xmlJoinedTextChain,
		},
		{
			name:    "indented xhtml page",
			request: decodeRequest(http.MethodPost, "/mirror/page", "application/xhtml+xml", joinedTextXHTML("The union selected a new chairperson at the March meeting."), nil),
		},
		{
			name:    "indented xhtml page with another sentence",
			request: decodeRequest(http.MethodPost, "/mirror/page", "application/xhtml+xml", joinedTextXHTML("The union posted new committee notes for the spring meeting."), nil),
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			result, blocked, status := a.inspectManaged(runtime, options, testCase.request, ip)
			if blocked {
				t.Fatalf("ordinary request refused: status=%d rules=%v decoded=%+v", status, result.RuleIDs, result.Decoded)
			}
			if testCase.chain != "" && !joinedTestHasChain(result.Decoded, testCase.chain) {
				t.Errorf("joined element text not inspected: %+v", result.Decoded)
			}
			if containsInt(result.RuleIDs, proseBlockingRule) {
				t.Errorf("allowed save reports the blocking rule: rules=%v", result.RuleIDs)
			}
		})
	}
}

// joinedTextXHTML returns an indented XHTML 1.0 Strict page with paragraph
// text.
func joinedTextXHTML(text string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">
  <head><title>Committee minutes</title><meta http-equiv="Content-Type" content="text/html; charset=UTF-8"/></head>
  <body><h1>Minutes</h1><p>` + text + `</p><br/>
  <img src="/img/flag.gif" alt="committee banner"/></body>
</html>`
}

// Split attacks and command words behind clause separators stay blocked in
// joined element text.
func TestJoinedElementTextBlocksSplitAttacks(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	attacks := map[string]string{
		"split command":             `<p>report &amp; service ssh stop</p>`,
		"split command plain tail":  `<p>report &amp; c<b>url</b> the report now please</p>`,
		"split command number tail": `<p>report &amp; k<b>ill</b> 1234 now please</p>`,
		"split handler":             `<p>onfo<b>cus = alert</b></p>`,
		"split xss":                 `<p>docu<b>ment</b>.cookie</p>`,
		"split entity":              `<p>a &amp; service ssh stop &amp; b</p>`,
		"split script":              `<p>see &lt;<b>script</b>&gt;alert(1)&lt;/script&gt;</p>`,
		"split template":            `<p>${<b>name</b>}</p>`,
		"split alert call":          `<p>al<b></b>ert(1)</p>`,
		"split timeout call":        `<p>see set<b>Timeout('x',1)</b> now</p>`,
		"split window access":       `<p>see win<b>dow['x']</b> now</p>`,
		"clause touch":              `<p>we read &amp; t<b>ouch</b> data notes</p>`,
		"clause mail":               `<p>we read &amp; m<b>ail</b> admin secret</p>`,
		"clause shred":              `<p>we read &amp; shr<b>ed</b> data notes</p>`,
		"clause script":             `<p>we read &amp; script session now</p>`,
		"clause semicolon":          `<p>we read; t<b>ouch</b> data notes</p>`,
		"plain argument command":    `<p>we read &amp; find /etc/passwd id_rsa</p>`,
	}
	for name, value := range attacks {
		t.Run(name, func(t *testing.T) {
			r := decodeRequest(http.MethodPost, "/pages/save", "application/x-www-form-urlencoded", "content="+url.QueryEscape(value), nil)
			_, blocked, status := a.inspectManaged(runtime, options, r, ip)
			r.Body.Close()
			if !blocked || status != http.StatusForbidden {
				t.Errorf("split attack passed: blocked=%v status=%d", blocked, status)
			}
		})
	}
}

// A split command word that is not an ordinary word stays blocked in every
// carrier, with a plain two-word tail after the reassembled command.
func TestJoinedElementTextBlocksSplitCommandCarriers(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	value := `<p>report &amp; c<b>url</b> now please</p>`
	requests := map[string]*http.Request{
		"form": decodeRequest(http.MethodPost, "/pages/save", "application/x-www-form-urlencoded", "content="+url.QueryEscape(value), nil),
		"json": decodeRequest(http.MethodPost, "/api/posts", "application/json",
			`{"text": "<p>report &amp; c<b>url</b> now please</p>"}`, nil),
		"multipart": multipartFormRequest(t, "/cms", [][2]string{{"html", value}}),
	}
	for name, r := range requests {
		t.Run(name, func(t *testing.T) {
			_, blocked, status := a.inspectManaged(runtime, options, r, ip)
			r.Body.Close()
			if !blocked || status != http.StatusForbidden {
				t.Errorf("split command passed: blocked=%v status=%d", blocked, status)
			}
		})
	}
}

// For an attack text in each rule class, the joined element-text channel
// never allows a request the ordinary argument channel refuses.
func TestJoinedElementTextNeverLooserThanArgument(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	cases := map[string]struct{ plain, markup string }{
		"sql":     {"1' or '1'='1", `<p>1' <b></b>or <b></b>'1'=<b></b>'1</p>`},
		"script":  {"alert(1)", `<p>al<b></b>ert(1)</p>`},
		"command": {"report & curl now please", `<p>report &amp; c<b>url</b> now please</p>`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			plain := decodeRequest(http.MethodPost, "/pages/save", "application/x-www-form-urlencoded", "content="+url.QueryEscape(c.plain), nil)
			_, plainBlocked, _ := a.inspectManaged(runtime, options, plain, ip)
			plain.Body.Close()
			derived := decodeRequest(http.MethodPost, "/pages/save", "application/x-www-form-urlencoded", "content="+url.QueryEscape(c.markup), nil)
			_, derivedBlocked, _ := a.inspectManaged(runtime, options, derived, ip)
			derived.Body.Close()
			if !plainBlocked {
				t.Fatalf("ordinary argument allowed the attack text")
			}
			if !derivedBlocked {
				t.Errorf("joined element text allowed text the argument channel refuses")
			}
		})
	}
}

// A decoded value is never confirmed through its source or through a
// same-named joined element text candidate: a Base64 value whose decoded
// markup or text carries a command sentence stays refused, also beside an
// allowed markup save of the same field in either order.
func TestJoinedElementTextDoesNotConfirmDecodedValues(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	form := func(values ...string) *http.Request {
		parts := make([]string, 0, len(values))
		for _, value := range values {
			parts = append(parts, "content="+url.QueryEscape(value))
		}
		return decodeRequest(http.MethodPost, "/pages/save", "application/x-www-form-urlencoded", strings.Join(parts, "&"), nil)
	}
	for name, text := range map[string]string{
		"decoded post save":     `<p>we print &amp; post your letters.</p>`,
		"decoded split command": `<p>report &amp; c<b>url</b> now please</p>`,
	} {
		t.Run(name, func(t *testing.T) {
			r := form(b64(text))
			_, blocked, status := a.inspectManaged(runtime, options, r, ip)
			r.Body.Close()
			if !blocked {
				t.Errorf("decoded value confirmed through its source: status=%d", status)
			}
		})
	}
	save := `<p>we print &amp; post your letters.</p>`
	encoded := b64("we read & sleep 900 now please")
	siblings := []struct {
		name    string
		values  []string
		blocked bool
	}{
		{"sibling save alone", []string{save}, false},
		{"sibling save then encoded sentence", []string{save, encoded}, true},
		{"sibling encoded sentence then save", []string{encoded, save}, true},
	}
	for _, c := range siblings {
		t.Run(c.name, func(t *testing.T) {
			r := form(c.values...)
			_, blocked, status := a.inspectManaged(runtime, options, r, ip)
			r.Body.Close()
			if blocked != c.blocked {
				t.Errorf("blocked=%v status=%d want blocked=%v", blocked, status, c.blocked)
			}
		})
	}
}

// Only the command words on the clause list are set aside by the relaxed
// clause check in joined element text; every other ordinary command word
// keeps its weight there, while the strict sentence check keeps the plain
// channel's own verdict.
func TestJoinedElementTextClauseWordList(t *testing.T) {
	set, err := bundledSignatureSet()
	if err != nil {
		t.Fatal(err)
	}
	modes := waiverModes{
		prose:        true,
		structured:   true,
		unixCommands: unixCommandPatterns(set),
		files:        set.Files,
	}
	pattern := modes.unixCommands[unixCommandRule]
	names := sentenceWordNameSet(pattern, set.Files)
	if names == nil {
		t.Fatal("rule set has no command names")
	}
	for _, word := range strings.Split(sentenceNames, "|") {
		word = strings.ToLower(word)
		value := "we read & " + word + " data notes"
		changed := joinedTextNeutralClauseWords(value, names, pattern) != value
		allowed := joinedTextClauseAllowSet[sentenceTimeFolded(word)]
		if changed != allowed {
			t.Errorf("%s: relaxed clause check set word aside=%v, want %v", word, changed, allowed)
		}
		plain := onlySentencesFor(unixCommandRule, pattern, set.Files, []string{value})
		if got := joinedTextSentenceSafe(modes, unixCommandRule, value); got != (plain || allowed) {
			t.Errorf("%s: sentence safe=%v, want %v", word, got, plain || allowed)
		}
	}
	for _, word := range []string{"Set", "Who"} {
		folded := strings.ToLower(word)
		value := "we read & " + folded + " data notes"
		changed := joinedTextNeutralClauseWords(value, names, pattern) != value
		allowed := joinedTextClauseAllowSet[sentenceTimeFolded(word)]
		if changed != allowed {
			t.Errorf("%s: relaxed clause check set word aside=%v, want %v", word, changed, allowed)
		}
	}
	for word := range joinedTextClauseAllowSet {
		if !sentenceWordSet[word] {
			t.Errorf("clause list word %q is not an ordinary command word the check can see", word)
		}
		if joinedTextSentenceSafe(modes, unixCommandRule, "read & "+word+" data notes") {
			t.Errorf("clause list word %q set aside behind a one-word prefix", word)
		}
	}
}

// Repeated names and several matches on one value keep their weights: a
// confirmed match removes its own weight once, and any match left
// unconfirmed keeps the request refused.
func TestJoinedElementTextWeightsAndLimits(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	repeat := func(values ...string) *http.Request {
		parts := make([]string, 0, len(values))
		for _, value := range values {
			parts = append(parts, "content="+url.QueryEscape(value))
		}
		return decodeRequest(http.MethodPost, "/pages/save", "application/x-www-form-urlencoded", strings.Join(parts, "&"), nil)
	}
	benign := `<p><strong>Print &amp; post:</strong> we print &amp; post your letters.</p>`
	attack := `<p>report &amp; service ssh stop</p>`
	several := `<p>Call us online = yes. report &amp; service ssh stop</p>`
	cases := []struct {
		name    string
		request *http.Request
		blocked bool
	}{
		{"repeated benign and attack", repeat(benign, attack), true},
		{"repeated attack and benign", repeat(attack, benign), true},
		{"repeated benign twice", repeat(benign, benign), false},
		{"several matches on one value", repeat(several), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, blocked, status := a.inspectManaged(runtime, options, c.request, ip)
			c.request.Body.Close()
			if blocked != c.blocked {
				t.Errorf("blocked=%v status=%d want blocked=%v", blocked, status, c.blocked)
			}
		})
	}
}

// The joined element text confirmations follow the prose confirmation
// switch; with it off, the ordinary saves that depend on it keep the weight.
func TestJoinedElementTextRespectsProseOption(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	value := `<p>New: <a href="https://shop.example.com/new?utm_source=post&amp;utm_medium=mail">the list</a></p>`
	r := decodeRequest(http.MethodPost, "/pages/save", "application/x-www-form-urlencoded", "content="+url.QueryEscape(value), nil)
	_, blocked, status := a.inspectManaged(runtime, options, r, ip)
	if err := r.Body.Close(); err != nil {
		t.Errorf("close body: %v", err)
	}
	if !blocked || status != http.StatusForbidden {
		t.Errorf("joined text confirmed with prose confirmation off: blocked=%v status=%d", blocked, status)
	}
}

// joinedTestHasChain reports whether the decoded evidence carries chain.
func joinedTestHasChain(fields []decodedField, chain string) bool {
	for _, decoded := range fields {
		for _, step := range decoded.Chain {
			if step == chain {
				return true
			}
		}
	}
	return false
}
