package app

import (
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// Ordinary HTML and XHTML saves whose joined element text matches an attack
// rule are allowed: the derived text gets the confirmations of its source
// value, and its own text must still carry no active content. A request
// refused here again fails the test.
func TestDerivedElementTextKeepsOrdinaryHTMLAllowed(t *testing.T) {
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
			name:    "form entity words",
			request: form("/pages/save", `<p><strong>Print &amp; post:</strong> we print &amp; post your letters.</p>`),
			chain:   xmlJoinedTextChain,
		},
		{
			name: "multipart inline tags inside a word",
			request: multipartFormRequest(t, "/cms", [][2]string{
				{"html", `<p>Call us <b>on</b>line = yes</p>`},
			}),
			chain: xmlJoinedTextChain,
		},
		{
			name:    "indented xhtml page",
			request: decodeRequest(http.MethodPost, "/mirror/page", "application/xhtml+xml", xhtmlPage("The union selected a new chairperson at the March meeting."), nil),
		},
		{
			name: "json link with several parameters",
			request: decodeRequest(http.MethodPost, "/api/posts", "application/json",
				`{"text": "<p>See <a href=\"https://shop.example.com/new?utm_source=post&amp;utm_medium=mail&amp;utm_campaign=spring&amp;ref=home\">the list</a></p>"}`, nil),
			chain: xmlJoinedTextChain,
		},
		{
			name:    "form entity word between words",
			request: form("/pages/save", `<p>Orders: we print &amp; post your letters.</p>`),
			chain:   xmlJoinedTextChain,
		},
		{
			name: "multipart inline tags inside another word",
			request: multipartFormRequest(t, "/cms", [][2]string{
				{"html", `<p>Read the <i>on</i>line = free</p>`},
			}),
			chain: xmlJoinedTextChain,
		},
		{
			name:    "indented xhtml page with another sentence",
			request: decodeRequest(http.MethodPost, "/mirror/page", "application/xhtml+xml", xhtmlPage("The union posted new committee notes for the spring meeting."), nil),
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			result, blocked, status := a.inspectManaged(runtime, options, testCase.request, ip)
			if blocked {
				t.Fatalf("ordinary request refused: status=%d rules=%v decoded=%+v", status, result.RuleIDs, result.Decoded)
			}
			if testCase.chain != "" && !resultHasDecoded(result.Decoded, testCase.chain) {
				t.Errorf("joined element text not inspected: %+v", result.Decoded)
			}
		})
	}
}

// xhtmlPage returns an indented XHTML 1.0 Strict page with paragraph text.
func xhtmlPage(text string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">
  <head><title>Committee minutes</title><meta http-equiv="Content-Type" content="text/html; charset=UTF-8"/></head>
  <body><h1>Minutes</h1><p>` + text + `</p><br/>
  <img src="/img/flag.gif" alt="committee banner"/></body>
</html>`
}

// Split attacks the joined element text reveals stay blocked even though the
// source markup itself is inert and its own confirmation waives the rule.
func TestDerivedElementTextStillBlocksSplitAttack(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := decodeRuntime(t, "block", nil)
	for name, value := range map[string]string{
		"split command":             `<p>report &amp; service ssh stop</p>`,
		"split command plain tail":  `<p>report &amp; c<b>url</b> the report now please</p>`,
		"split command number tail": `<p>report &amp; k<b>ill</b> 1234 now please</p>`,
		"split handler":             `<p>onfo<b>cus = alert</b></p>`,
		"split xss":                 `<p>docu<b>ment</b>.cookie</p>`,
		"split entity":              `<p>a &amp; service ssh stop &amp; b</p>`,
		"split script":              `<p>see &lt;<b>script</b>&gt;alert(1)&lt;/script&gt;</p>`,
		"split template":            `<p>${<b>name</b>}</p>`,
	} {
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
func TestDerivedElementTextBlocksSplitCommandCarriers(t *testing.T) {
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

// For an attack text in each rule class, the derived element-text channel
// never allows a request the ordinary argument channel refuses.
func TestDerivedElementTextNeverLooserThanArgument(t *testing.T) {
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
				t.Errorf("derived element text allowed text the argument channel refuses")
			}
		})
	}
}

// Repeated names, several matches on one value and a small argument limit
// keep their weights: a confirmed match removes its own weight once, and any
// match left unconfirmed or cut by a limit keeps the request refused.
func TestDerivedElementTextWeightsAndLimits(t *testing.T) {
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
	limitedA, limitedRuntime, limitedOptions := decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.ArgumentLimit = 1 })
	t.Run("limit keeps single benign value", func(t *testing.T) {
		r := decodeRequest(http.MethodPost, "/pages/save", "application/x-www-form-urlencoded", "content="+url.QueryEscape(benign), nil)
		_, blocked, status := limitedA.inspectManaged(limitedRuntime, limitedOptions, r, ip)
		r.Body.Close()
		if blocked {
			t.Errorf("single benign value refused at limit: status=%d", status)
		}
	})
	t.Run("limit keeps repeated attack refused", func(t *testing.T) {
		r := repeat(benign, attack)
		_, blocked, status := limitedA.inspectManaged(limitedRuntime, limitedOptions, r, ip)
		r.Body.Close()
		if !blocked {
			t.Errorf("repeated attack allowed at limit: status=%d", status)
		}
	})
}
