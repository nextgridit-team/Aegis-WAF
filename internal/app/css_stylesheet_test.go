package app

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

const cssThemeSheet = "@import url('https://fonts.example.com/css?family=Inter');\nbody { font-family: Inter, sans-serif; }\n.hero { background: url(/img/hero.jpg) no-repeat center; }\n/* mobile */\n@media (max-width: 600px) { .hero { display: none; } }"

func TestStylesheets(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		cssThemeSheet,
		"@import url(\"https://fonts.example.com/css?family=Roboto\");\nh1 { font-weight: 700; }",
		"@import 'https://fonts.example.com/theme.css';\nbody { color: #222; }",
		"@import url(https://fonts.example.com/css);\nbody { margin: 0; }",
		"@import url(/assets/fonts.css);\nbody { line-height: 1.5; }",
		"@import url('https://fonts.example.com/print.css') print;\n@media (max-width: 600px) { .hero { display: none; } }",
		"@import /* web font */ url('https://fonts.example.com/css?family=Open+Sans');\nbody { font-family: \"Open Sans\", Arial, sans-serif; }",
		"@import url('https://fonts.example.com/base.css') layer(base);\nbody { color: rgb(33, 37, 41); }",
		"@import url('https://fonts.example.com/css?family=Open+Sans%3A400%2C700&display=swap');\nbody { color: #222; }",
		"@import url('https://fonts.example.com/base.css');\ninput[type=\"email\"] { border: 1px solid #ccc; }\n.field:focus { outline: 2px solid #0b5fff !important; }",
		"@import url('https://fonts.example.com/base.css');\n@font-face { font-family: 'Inter'; src: url('/fonts/inter.woff2') format('woff2'); }",
		"@import url('https://fonts.example.com/base.css');\n@keyframes fade { from { opacity: 0; } to { opacity: 1; } }\n@supports (display: grid) { .grid { display: grid; gap: calc(1rem + 2px); } }",
	} {
		if !isStylesheet(value) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	if !onlyStylesheets([]string{cssThemeSheet, "@import 'https://fonts.example.com/theme.css';\nbody { color: #222; }"}) ||
		onlyStylesheets(nil) || onlyStylesheets([]string{}) {
		t.Error("wrong verdict on several values or on none")
	}
	big := "@import url('https://fonts.example.com/css');\n" + strings.Repeat(" ", cssStylesheetMaxBytes)
	if isStylesheet(big) || onlyStylesheets([]string{big}) {
		t.Error("the size is not bounded")
	}
	half := "@import url('https://fonts.example.com/css');\n" + strings.Repeat(" ", cssStylesheetMaxBytes/2)
	if !isStylesheet(half) || onlyStylesheets([]string{half, half}) {
		t.Error("the size is not bounded over all values")
	}
}

func TestStylesheetAttacks(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"nothing": "", "blank": " ", "no import": "body { color: red; }",
		"javascript import":     "@import url('javascript:alert(1)');",
		"javascript double":     "@import url(\"javascript:alert(1)\");\nbody { color: red; }",
		"javascript uppercase":  "@IMPORT URL('JAVASCRIPT:alert(1)');",
		"data css":              "@import url('data:text/css,body{color:red}');",
		"data base64":           "@import url('data:text/css;base64,Ym9keXtjb2xvcjpyZWR9');",
		"data svg":              "@import url('https://fonts.example.com/css');\n.x { background: url('data:image/svg+xml,<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>'); }",
		"expression":            "@import url('https://fonts.example.com/css');\n.x { width: expression(alert(1)); }",
		"expression space":      "@import url('https://fonts.example.com/css');\n.x { width: expression (alert(1)); }",
		"behavior":              "@import url('https://fonts.example.com/css');\n.x { behavior: url(x.htc); }",
		"ms behavior":           "@import url('https://fonts.example.com/css');\n.x { -ms-behavior: url(x.htc); }",
		"moz binding":           "@import url('https://fonts.example.com/css');\n.x { -moz-binding: url('https://example.com/x.xml#xss'); }",
		"moz binding space":     "@import url('https://fonts.example.com/css');\n.x { -moz-binding : url('https://example.com/x.xml'); }",
		"close style":           "@import url('https://fonts.example.com/css');\n</style><script>alert(1)</script>",
		"html image":            "@import url('https://fonts.example.com/css');\n<img src=x onerror=alert(1)>",
		"html button":           "@import url('https://fonts.example.com/css');\n<button onclick=\"alert(1)\">Go</button>",
		"quote unterminated":    "@import url('https://fonts.example.com/css');\n.x { font-family: 'Arial; }",
		"string unterminated":   "@import url(\"https://fonts.example.com/css\");\n.x { content: \"open; }",
		"unbalanced brace":      "@import url('https://fonts.example.com/css');\nbody { color: red;",
		"extra brace":           "@import url('https://fonts.example.com/css');\n} body { color: red; }",
		"unbalanced paren":      "@import url('https://fonts.example.com/css'; body { color: red; }",
		"trailing paren":        "@import url('https://fonts.example.com/css');\n.x { color: red; } )",
		"unterminated comment":  "@import url('https://fonts.example.com/css');\n/* theme",
		"word split comment":    "@im/*x*/port url('https://fonts.example.com/css');",
		"space in at keyword":   "@ import url('https://fonts.example.com/css');",
		"beside javascript":     "@import url('https://fonts.example.com/css');\n.x { background: url(javascript:alert(1)); }",
		"css escape javascript": "@import url('https://fonts.example.com/css');\n.x { background: url(\\6a avascript:alert(1)); }",
		"vbscript":              "@import url('https://fonts.example.com/css');\n.x { background: url('vbscript:msgbox(1)'); }",
		"bare javascript":       "javascript:alert(1)", "bare data": "data:text/css,body{color:red}",
		"commented javascript": "/* @import url('javascript:alert(1)'); */ body { color: red; }",
		"html before import":   "<style>@import url('https://fonts.example.com/css');</style>",
		"NUL":                  "@import url('https://fonts.example.com/css');\x00 body { color: red; }",
		"control":              "@import url('https://fonts.example.com/css');\x01 body { color: red; }",
		"invalid UTF-8":        "@import url('https://fonts.example.com/css');\n\xff",
		"newline in string":    "@import url('https://fonts.example.com/css');\n.x { content: \"open\nclose\"; }",
		"too long":             "@import url('https://fonts.example.com/css');\n" + strings.Repeat(" ", cssStylesheetMaxBytes),
		"deep nesting":         "@import url('https://fonts.example.com/css');\n" + strings.Repeat("{", cssStylesheetMaxDepth+1) + strings.Repeat("}", cssStylesheetMaxDepth+1),
	} {
		if isStylesheet(value) || onlyStylesheets([]string{cssThemeSheet, value}) || onlyStylesheets([]string{value, cssThemeSheet}) {
			t.Errorf("%s: confirmed %q", name, value)
		}
	}
}

func TestStylesheetsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	off, offRuntime, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	validJSON := "@import url('https://fonts.example.com/css');\\nbody { font-family: Inter, sans-serif; }"
	requests := map[string]func() *http.Request{
		"form": func() *http.Request {
			return proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape(cssThemeSheet))
		},
		"json": func() *http.Request {
			return decodeRequest("POST", "/admin/theme/custom-css", "application/json", `{"name":"Theme","custom_css":"`+validJSON+`"}`, nil)
		},
		"nested json": func() *http.Request {
			return decodeRequest("POST", "/admin/theme/custom-css", "application/json", `{"theme":{"stylesheet":"`+validJSON+`"}}`, nil)
		},
		"query": func() *http.Request {
			return proseRequest("GET", "/admin/theme/preview?css="+url.QueryEscape(cssThemeSheet), "")
		},
	}
	for name, request := range requests {
		if result, blocked := markupInspect(off, offRuntime, offOptions, request()); !blocked || !slices.Contains(result.RuleIDs, cssImportRule) || slices.Contains(result.ProseWaived, cssImportRule) {
			t.Errorf("%s off: the default behaviour must refuse it: blocked=%v ids=%v waived=%v", name, blocked, result.RuleIDs, result.ProseWaived)
		}
		result, blocked := markupInspect(a, runtime, options, request())
		if blocked || !slices.Equal(result.ProseWaived, []int{cssImportRule}) || !slices.Contains(result.RuleIDs, cssImportRule) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", name, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	for name, request := range map[string]*http.Request{
		"second value": proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape(cssThemeSheet)+"&css="+url.QueryEscape("@import url('javascript:alert(1)');")),
		"attack form":  proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape("@import url('https://fonts.example.com/css');\n.x { width: expression(alert(1)); }")),
	} {
		result, blocked := markupInspect(a, runtime, options, request)
		if !blocked || slices.Contains(result.ProseWaived, cssImportRule) {
			t.Errorf("%s: passed or waived 941170: blocked=%v ids=%v waived=%v", name, blocked, result.RuleIDs, result.ProseWaived)
		}
	}
	for name, request := range map[string]*http.Request{
		"other field": decodeRequest("POST", "/admin/theme/custom-css", "application/json", `{"css":"`+validJSON+`","note":"@import url('javascript:alert(1)');"}`, nil),
		"json second": decodeRequest("POST", "/admin/theme/custom-css", "application/json", `{"css":"`+validJSON+`","theme":"@import url('javascript:alert(1)');"}`, nil),
	} {
		if _, blocked := markupInspect(a, runtime, options, request); !blocked {
			t.Errorf("%s: passed", name)
		}
	}
	for name, value := range map[string]string{
		"entity javascript":  "@import url('https://fonts.example.com/css');\n.x { background: url(&#106;avascript:alert(1)); }",
		"percent javascript": "@import url('https://fonts.example.com/css');\n.x { background: url(%6aavascript:alert(1)); }",
		"hex entity colon":   "@import url('https://fonts.example.com/css');\n.x { background: url(javascript&#58;alert(1)); }",
		"entity tag":         "@import url('https://fonts.example.com/css');\n&#60;script&#62;alert(1)&#60;/script&#62;",
		"percent tag":        "@import url('https://fonts.example.com/css');\n%3Cscript%3Ealert(1)%3C/script%3E",
	} {
		request := proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape(value))
		result, blocked := markupInspect(a, runtime, options, request)
		if !blocked || !slices.Contains(result.RuleIDs, cssImportRule) || slices.Contains(result.ProseWaived, cssImportRule) {
			t.Errorf("%s: passed or waived 941170: blocked=%v ids=%v waived=%v", name, blocked, result.RuleIDs, result.ProseWaived)
		}
		if _, offBlocked := markupInspect(off, offRuntime, offOptions, proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape(value))); !offBlocked {
			t.Errorf("%s off: passed", name)
		}
	}
}

func TestStylesheetsRepeatedValues(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	css := "@import url('https://fonts.example.com/css');\n.x { background: url(%64ata:text/css,body{color:red}); }"
	for name, query := range map[string]string{
		"second value": url.QueryEscape(cssThemeSheet) + "&css=" + url.QueryEscape(css),
		"first value":  url.QueryEscape(css) + "&css=" + url.QueryEscape(cssThemeSheet),
	} {
		request := proseRequest("POST", "/admin/theme/custom-css", "css="+query)
		result, blocked := markupInspect(a, runtime, options, request)
		if !blocked || !slices.Contains(result.RuleIDs, cssImportRule) {
			t.Errorf("%s: passed: blocked=%v ids=%v waived=%v", name, blocked, result.RuleIDs, result.ProseWaived)
		}
	}
	request := proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape(cssThemeSheet)+"&css="+url.QueryEscape(cssThemeSheet))
	result, blocked := markupInspect(a, runtime, options, request)
	if blocked || !slices.Equal(result.ProseWaived, []int{cssImportRule}) {
		t.Errorf("plain pair: blocked=%v ids=%v waived=%v", blocked, result.RuleIDs, result.ProseWaived)
	}
}

func FuzzCSSStylesheets(f *testing.F) {
	for _, seed := range []string{cssThemeSheet, "@import url('https://fonts.example.com/css');", "@import 'https://fonts.example.com/theme.css';", "body { color: red; }", "@import url('javascript:alert(1)');", "@import url('", "/* x */", "@import url('https://fonts.example.com/css');\n.x { width: expression(alert(1)); }"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if isStylesheet(value) {
			if len(value) == 0 || len(value) > cssStylesheetMaxBytes || cssHasForbidden(asciiLower(value)) {
				t.Fatalf("confirmed an impossible value %q", value)
			}
		}
		for _, attack := range []string{
			value + " <script>alert(1)</script>", value + " javascript:alert(1)",
			value + " expression(alert(1))", value + " behavior:url(x.htc)",
			value + " -moz-binding:url(x)", value + " data:text/css,x",
			value + " </style>", value + " \\6a avascript:alert(1)",
			"<script>" + value, "javascript:" + value,
		} {
			if isStylesheet(attack) {
				t.Fatalf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkCSSStylesheets(b *testing.B) {
	fill := func(start, part, end string) string {
		return start + strings.Repeat(part, (cssStylesheetMaxBytes-len(start)-len(end))/len(part)) + end
	}
	for name, value := range map[string]string{
		"theme":        cssThemeSheet,
		"imports":      fill("@import url('https://fonts.example.com/css');\n", "@import url('https://fonts.example.com/css');\n", ""),
		"braces":       fill("@import url('https://fonts.example.com/css');\n", ".a{b:c;}\n", ""),
		"comments":     fill("@import url('https://fonts.example.com/css');\n", "/*comment*/", ""),
		"strings":      fill("@import url('https://fonts.example.com/css');\n", "a{b:\"xxxxxxxxxxxxxxxx\"}\n", ""),
		"spaces":       fill("@import url('https://fonts.example.com/css');\n", " ", ""),
		"angle":        fill("@import url('https://fonts.example.com/css');\n", "a", "") + "<",
		"javascript":   fill("@import url('https://fonts.example.com/css');\n", "javascrip ", "") + "t:",
		"expression":   fill("@import url('https://fonts.example.com/css');\n", "expressio ", "") + "n(",
		"open quote":   fill("@import url('https://fonts.example.com/css');\n", "a\"", ""),
		"open comment": fill("@import url('https://fonts.example.com/css');\n", "/*", ""),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyStylesheets([]string{value})
			}
		})
	}
}
