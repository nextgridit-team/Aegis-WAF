package app

import (
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	markupLandingPage = `<section style="max-width:48rem"><h2>About</h2><p>We build tooling for small teams.</p></section>`
	markupBlockSave   = "<!-- wp:heading {\"level\":3} -->\n<h3 class=\"wp-block-heading\">Hours</h3>\n<!-- /wp:heading -->"
	markupImageSave   = `<p>The <strong>meeting</strong> is on 4 March.</p><p><img src="/files/hall.jpg" alt="Hall" width="640" height="360" /></p>`
	markupMailSave    = `<table width="100%" cellpadding="0"><tr><td align="center"><a href="https://shop.example.com/sale?utm_source=winter&amp;id=4" style="color:#fff;background:#0a7;padding:12px 24px">Shop now</a></td></tr></table>`
)

func TestInertMarkup(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"landing page":     markupLandingPage,
		"block save":       markupBlockSave,
		"image":            markupImageSave,
		"mail table":       markupMailSave,
		"heading id":       `<h2 id="shipping">Shipping</h2><p><a href="#returns">Returns</a></p>`,
		"rgb and quotes":   `<span style="background-color: rgb(255, 255, 0); font-family: 'Segoe UI', sans-serif">It's "new"</span>`,
		"self-closing":     "<!-- wp:separator /-->",
		"single quotes":    `<img src='https://cdn.example.com/a/b.png' alt='A'>`,
		"mailto":           `<a href="mailto:info@example.com" rel="noopener" target="_blank">Mail</a>`,
		"line breaks":      "<p>one</p>\r\n\t<p>two</p>",
		"non-ASCII prose":  "<p style=\"color:red\">Où est l’été ?</p>",
		"important colour": `<p style="color:#333 !important">x</p>`,
	} {
		if !inertRawMarkup(value) {
			t.Errorf("%s: not inert: %q", name, value)
		}
	}
}

func TestInertMarkupRejects(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"no markup":              "just a sentence",
		"empty":                  "",
		"script":                 "<p>a</p><script>alert(1)</script>",
		"handler":                `<img src="/a.png" onerror="alert(1)">`,
		"slash separator":        `<img/src="/a.png"/onload=alert(1)>`,
		"unquoted value":         "<p align=center>a</p>",
		"bare attribute":         "<p hidden>a</p>",
		"unclosed tag":           `<p style="color:red"`,
		"unclosed attribute":     `<img src="/a.png alt=`,
		"svg":                    "<svg></svg>",
		"iframe":                 `<iframe src="https://video.example.com/1"></iframe>`,
		"form":                   `<form action="/x"></form>`,
		"base":                   `<base href="https://a.example/">`,
		"closing with attribute": `<p>a</p class="b">`,
		"closing textarea":       "<b>a</b></textarea>",
		"stray bracket":          "<p>a > b</p>",
		"script link":            `<a href="javascript:alert(1)">a</a>`,
		"mixed-case script link": `<a href="JaVaScRiPt:alert(1)">a</a>`,
		"entity script link":     `<a href="java&#x73;cript:alert(1)">a</a>`,
		"space before scheme":    `<a href=" javascript:alert(1)">a</a>`,
		"tab in scheme":          "<a href=\"java\tscript:alert(1)\">a</a>",
		"data link":              `<a href="data:text/html,x">a</a>`,
		"scheme-relative link":   `<a href="//files.example.net/x">a</a>`,
		"backslash link":         `<a href="/\files.example.net/x">a</a>`,
		"href on another tag":    `<p href="/a">a</p>`,
		"image without file":     `<img src="/logout">`,
		"image with query":       `<img src="/transfer?to=1&x=.png">`,
		"scheme-relative image":  `<img src="//files.example.net/a.png">`,
		"style url":              `<p style="background:url(/a.png)">a</p>`,
		"style expression":       `<p style="width:expression(alert(1))">a</p>`,
		"style binding":          `<p style="-moz-binding:x">a</p>`,
		"style overlay":          `<a href="/a" style="position:fixed">a</a>`,
		"style negative":         `<p style="margin-top:-900px">a</p>`,
		"style negative second":  `<p style="margin:0 -900px">a</p>`,
		"style escape":           `<p style="color:\72 ed">a</p>`,
		"style comment":          `<p style="color:/**/red">a</p>`,
		"id on a link":           `<a id="config" href="/a">a</a>`,
		"name attribute":         `<img name="body" src="/a.png">`,
		"data attribute":         `<p data-bind="html:x">a</p>`,
		"attribute break-out":    `<b>x</b>" onfocus=alert(1) x="`,
		"break-out in title":     `<b title=" style=a ">x</b>`,
		"conditional comment":    "<!--[if IE]><p>a</p><![endif]-->",
		"empty comment":          "<!--><p>a</p>",
		"comment bang close":     "<!-- wp:paragraph --!><p>a</p>",
		"comment inner close":    `<!-- wp:a {"b":"-- c"} --><p>a</p>`,
		"comment with equals":    `<!-- wp:a {"b":" style=x "} --><p>a</p>`,
		"DOM name":               "<p>document.cookie</p>",
		"DOM name, spaced":       "<p>window . location</p>",
		"DOM property":           "<p>x.innerHTML</p>",
		"CDATA":                  "<p>a</p><![CDATA[x]]>",
		"backtick":               "<p>`a`</p>",
		"backslash":              `<p>\x3cscript\x3e</p>`,
		"too long":               "<p>" + strings.Repeat("a", markupMaxBytes) + "</p>",
		"too many tokens":        strings.Repeat("<br>", markupMaxTokens+1),
		"control character":      "<p>a\x00b</p>",
		"invalid UTF-8":          "<p>a\xc0\xbcb</p>",
	} {
		if inertRawMarkup(value) {
			t.Errorf("%s: accepted as inert: %q", name, value)
		}
	}
	if !inertMarkup(strings.Repeat("<br>", markupMaxTokens)) {
		t.Error("a value exactly at the token bound must still be parsed")
	}
}

func markupRequest(value string) *http.Request {
	return proseRequest("POST", "/cms/save", "title=News&body="+url.QueryEscape(value))
}

func markupInspect(a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, r *http.Request) (managedSignatureResult, bool) {
	result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("203.0.113.4"))
	return result, blocked
}

func TestMarkupConfirmationLetsEditorSavesThrough(t *testing.T) {
	t.Parallel()
	off, offRuntime, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.MarkupConfirmation = "off" })
	a, runtime, options := proseRuntime(t, "block", nil)
	if options.MarkupConfirmation != "on" {
		t.Fatal("markup confirmation must default to on")
	}
	for name, value := range map[string]string{
		"landing page": markupLandingPage, "block save": markupBlockSave,
		"image": markupImageSave, "mail table": markupMailSave,
	} {
		t.Run(name, func(t *testing.T) {
			if result, blocked := markupInspect(off, offRuntime, offOptions, markupRequest(value)); !blocked || len(result.MarkupWaived) > 0 {
				t.Fatalf("precondition: must block without the confirmation: %+v", result)
			}
			result, blocked := markupInspect(a, runtime, options, markupRequest(value))
			if blocked {
				t.Fatalf("editor save blocked: %+v", result)
			}
			if len(result.MarkupWaived) == 0 {
				t.Fatalf("the evidence must name the waived rules: %+v", result)
			}
			for _, id := range result.MarkupWaived {
				if !markupWaivedRules[id] || !slices.Contains(result.RuleIDs, id) {
					t.Errorf("rule %d is outside the waiver set or missing from the rule ids: %+v", id, result)
				}
			}
		})
	}
}

func TestMarkupConfirmationKeepsAttacksBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	page := url.QueryEscape(markupLandingPage)
	for name, body := range map[string]string{
		"handler after markup":     "body=" + page + url.QueryEscape(`<img src="/a.png" onerror="alert(1)">`),
		"double-encoded svg":       "body=" + page + url.QueryEscape(url.QueryEscape("<svg onload=alert(1)>")),
		"double-encoded style":     "body=" + page + url.QueryEscape(url.QueryEscape(`<style>@import '//files.example.net/a.css'</style>`)),
		"fullwidth brackets":       "body=" + page + url.QueryEscape("＜svg onload=alert(1)＞"),
		"entity-encoded svg":       "body=" + page + url.QueryEscape("&lt;svg onload=alert(1)&gt;"),
		"second value":             "body=" + page + "&body=" + url.QueryEscape("<svg/onload=alert(1)>"),
		"second argument":          "body=" + page + "&title=" + url.QueryEscape("<svg/onload=alert(1)>"),
		"SQL injection in text":    "body=" + url.QueryEscape(`<p style="color:red">x' union select password from users-- </p>`),
		"command in text":          "body=" + url.QueryEscape(`<p style="color:red">x; cat /etc/passwd</p>`),
		"attribute break-out":      "body=" + url.QueryEscape(`<b style="color:red">x</b>" onfocus=alert(1) autofocus x="`),
		"DOM code in block markup": "body=" + url.QueryEscape("<!-- wp:html --><p>document.write(1)</p><!-- /wp:html -->"),
	} {
		t.Run(name, func(t *testing.T) {
			result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/cms/save", body))
			if !blocked || !slices.Contains(result.RuleIDs, proseBlockingRule) {
				t.Errorf("attack passed or lost its 949110 attribution: blocked=%v %+v", blocked, result)
			}
		})
	}
}

// Values Aegis itself adds as arguments (headers, path segments) are never
// editor content, so markup in them keeps its weight.
func TestMarkupConfirmationIgnoresHeaders(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	r := proseRequest("GET", "/", "")
	r.Header.Set("X-Note", markupLandingPage)
	if result, blocked := markupInspect(a, runtime, options, r); !blocked || len(result.MarkupWaived) > 0 {
		t.Fatalf("markup in a header was waived: blocked=%v %+v", blocked, result)
	}
}

func TestMarkupConfirmationSettings(t *testing.T) {
	t.Parallel()
	if _, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", MarkupConfirmation: "sometimes"}); e == nil {
		t.Fatal("an unknown setting must be rejected")
	}
	// It works with every other waiver family off.
	a, runtime, options := proseRuntime(t, "block", func(o *managedSignatureOptions) {
		o.ProseConfirmation, o.GraphQLConfirmation = "off", "off"
	})
	if result, blocked := markupInspect(a, runtime, options, markupRequest(markupImageSave)); blocked || len(result.MarkupWaived) == 0 {
		t.Fatalf("markup confirmation must not depend on the other families: blocked=%v %+v", blocked, result)
	}
	// Stacked policies: off counts more weight, so it wins in either order.
	for _, order := range [][2]string{{"on", "off"}, {"off", "on"}} {
		members := make([]scopeMember, 0, len(order))
		for _, setting := range order {
			options, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "x", Mode: "block", MarkupConfirmation: setting})
			if e != nil {
				t.Fatal(e)
			}
			members = append(members, scopeMember{managed: options})
		}
		composed, e := composeManagedOptions(members)
		if e != nil || composed.MarkupConfirmation != "off" {
			t.Errorf("composing %v gave %q, %v; want off", order, composed.MarkupConfirmation, e)
		}
	}
}

// 941180 is waived for its comment-opener phrase only, so inertMarkup must
// refuse every other phrase in the bundled rule. A CRS update that adds one
// fails here until markupScript covers it.
func TestMarkupScriptCoversTheKeywordRule(t *testing.T) {
	t.Parallel()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	rule := regexp.MustCompile(`"@pm ([^"]+)" \\\s*"id:941180,`).FindSubmatch(set.Files["@owasp_crs/REQUEST-941-APPLICATION-ATTACK-XSS.conf"])
	if rule == nil {
		t.Fatal("rule 941180 not found in the bundled set")
	}
	for _, phrase := range strings.Fields(string(rule[1])) {
		if phrase != "<!--" && phrase != "-->" && inertMarkup("<p>"+phrase+"</p>") {
			t.Errorf("phrase %q of 941180 is accepted as inert", phrase)
		}
	}
}

// Repeating one parameter must not make each hit parse every value again.
// The full 50-to-500 size step runs without the race detector; the race job
// compares 20 values with 200, the same 10x step.
func TestMarkupConfirmationRepeatedValuesStayLinear(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	value := "&body=" + url.QueryEscape(`<p style="color:red">`+strings.Repeat("word ", 40)+"</p>")
	elapsed := func(count int) time.Duration {
		body := "a=1" + strings.Repeat(value, count)
		best := time.Hour
		for range 2 {
			start := time.Now()
			if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/cms/save", body)); blocked {
				t.Fatalf("%d inert values blocked: %+v", count, result)
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	smallCount, largeCount := 50, 500
	if raceDetectorEnabled {
		smallCount, largeCount = 20, 200
	}
	small, large := elapsed(smallCount), elapsed(largeCount)
	if large > 40*small {
		t.Fatalf("10x the values (%d against %d) took %v against %v; the cost must stay about linear", largeCount, smallCount, large, small)
	}
}

func FuzzInertMarkup(f *testing.F) {
	for _, seed := range []string{markupLandingPage, markupBlockSave, markupImageSave, markupMailSave, `<a href="javascript:x">`, "<!--><p>", documentMail, documentOld} {
		f.Add(seed)
	}
	danger := regexp.MustCompile(`(?i)<\s*/?\s*(?:script|iframe|object|embed|svg|math|form|input|base|link|style)\b|<meta[^>]*http-equiv=["'](?:refresh|set-|content-s|default)|<[^>]*[\s/"']on[a-z]+\s*=|(?:href|src)=["']\s*(?:javascript|data|vbscript):`)
	f.Fuzz(func(t *testing.T, value string) {
		if inertRawMarkup(value) && danger.MatchString(value) {
			t.Fatalf("active markup accepted as inert: %q", value)
		}
	})
}

func BenchmarkMarkupConfirmation(b *testing.B) {
	for name, value := range map[string]string{
		"save": markupMailSave, "save-60KiB": strings.Repeat(markupLandingPage, 60<<10/len(markupLandingPage)),
	} {
		for _, mode := range []string{"on", "off"} {
			b.Run(name+"/markup="+mode, func(b *testing.B) {
				a, runtime, options := proseRuntime(b, "observe", func(o *managedSignatureOptions) { o.MarkupConfirmation = mode })
				b.ReportAllocs()
				for b.Loop() {
					markupInspect(a, runtime, options, markupRequest(value))
				}
			})
		}
	}
	b.Run("parser-64KiB", func(b *testing.B) {
		value := strings.Repeat(markupLandingPage, markupMaxBytes/len(markupLandingPage))
		b.SetBytes(int64(len(value)))
		for b.Loop() {
			inertRawMarkup(value)
		}
	})
}
