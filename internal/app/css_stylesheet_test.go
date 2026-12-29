package app

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// cssFontHosts are the hosts the declaration of the test theme fields allows
// a remote import to name.
var cssFontHosts = map[string]bool{"fonts.example.com": true}

const cssThemeSheet = "@import url('https://fonts.example.com/css?family=Inter');\nbody { font-family: Inter, sans-serif; }\n.hero { background: url(/img/hero.jpg) no-repeat center; }\n/* mobile */\n@media (max-width: 600px) { .hero { display: none; } }"

// cssRelativeSheet is the same theme with a same-origin import only.
const cssRelativeSheet = "@import url(/assets/fonts.css);\nbody { font-family: Inter, sans-serif; }\n.hero { background: url(/img/hero.jpg) no-repeat center; }"

// themeDeclarations declares the theme custom CSS field of one name on the
// theme paths, with the hosts its remote imports may name.
func themeDeclarations(name string, hosts ...string) []fieldDeclaration {
	out := make([]fieldDeclaration, 0, 3)
	for _, location := range []string{"form", "query", "json"} {
		out = append(out, fieldDeclaration{
			PathPrefix:  "/admin/theme",
			Location:    location,
			FieldName:   name,
			ContentType: themeCSSContentType,
			ImportHosts: hosts,
		})
	}
	return out
}

func TestStylesheets(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		cssThemeSheet,
		"@import url(\"https://fonts.example.com/css?family=Roboto\");\nh1 { font-weight: 700; }",
		"@import 'https://fonts.example.com/theme.css';\nbody { color: #222; }",
		"@import url(https://fonts.example.com/css);\nbody { margin: 0; }",
		"@import url('https://fonts.example.com/print.css') print;\n@media (max-width: 600px) { .hero { display: none; } }",
		"@import /* web font */ url('https://fonts.example.com/css?family=Open+Sans');\nbody { font-family: \"Open Sans\", Arial, sans-serif; }",
		"@import url('https://fonts.example.com/base.css') layer(base);\nbody { color: rgb(33, 37, 41); }",
		"@import url('https://fonts.example.com/css?family=Open+Sans%3A400%2C700&display=swap');\nbody { color: #222; }",
		"@import url('https://fonts.example.com/base.css');\ninput[type=\"email\"] { border: 1px solid #ccc; }\n.field:focus { outline: 2px solid #0b5fff !important; }",
		"@import url('https://fonts.example.com/base.css');\n@font-face { font-family: 'Inter'; src: url('/fonts/inter.woff2') format('woff2'); }",
		"@import url('https://fonts.example.com/base.css');\n@keyframes fade { from { opacity: 0; } to { opacity: 1; } }\n@supports (display: grid) { .grid { display: grid; gap: calc(1rem + 2px); } }",
		"@import url( 'https://fonts.example.com/base.css' );\nbody { color: #222; }",
		"@import \"https://fonts.example.com/theme.css\";\nbody { color: #222; }",
		"@import url(https://FONTS.example.com/css);\nbody { color: #222; }",
		"@import url('https://fonts.example.com:8443/base.css');\nbody { color: #222; }",
		"@import url('https://user@fonts.example.com/base.css');\nbody { color: #222; }",
		"@import url(//fonts.example.com/base.css);\nbody { color: #222; }",
		"@import url(http:fonts.example.com/base.css);\nbody { color: #222; }",
	} {
		if !isStylesheet(value, cssFontHosts) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	for _, value := range []string{
		cssRelativeSheet,
		"@import url(/assets/fonts.css);\nbody { line-height: 1.5; }",
		"@import 'fonts.css';\nbody { color: #222; }",
		"@import \"./theme/print.css\";\nbody { color: #222; }",
		"@import url(fonts.css);\nbody { color: #222; }",
		"@import url(/assets/fonts.css) print;\nbody { color: #222; }",
		"@import url(/a:12.css);\nbody { color: #222; }",
	} {
		if !isStylesheet(value, nil) {
			t.Errorf("not confirmed without a declaration: %q", value)
		}
	}
	if !onlyStylesheets([]string{cssThemeSheet, "@import 'https://fonts.example.com/theme.css';\nbody { color: #222; }"}, cssFontHosts) ||
		onlyStylesheets(nil, nil) || onlyStylesheets([]string{}, nil) {
		t.Error("wrong verdict on several values or on none")
	}
	big := "@import url('https://fonts.example.com/css');\n" + strings.Repeat(" ", cssStylesheetMaxBytes)
	if isStylesheet(big, cssFontHosts) || onlyStylesheets([]string{big}, cssFontHosts) {
		t.Error("the size is not bounded")
	}
	half := "@import url('https://fonts.example.com/css');\n" + strings.Repeat(" ", cssStylesheetMaxBytes/2)
	if !isStylesheet(half, cssFontHosts) || onlyStylesheets([]string{half, half}, cssFontHosts) {
		t.Error("the size is not bounded over all values")
	}
}

func TestStylesheetAttacks(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"nothing": "", "blank": " ", "no import": "body { color: red; }",
		"javascript import":     "@import url('javascript:alert(1)');",
		"javascript double":     "@import url(\"javascript:alert(1)\");\nbody { color: red; }",
		"javascript uppercase":  "@import URL('JAVASCRIPT:alert(1)');",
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
		if isStylesheet(value, cssFontHosts) || onlyStylesheets([]string{cssThemeSheet, value}, cssFontHosts) || onlyStylesheets([]string{value, cssThemeSheet}, cssFontHosts) {
			t.Errorf("%s: confirmed %q", name, value)
		}
	}
}

// TestStylesheetImportOrigins holds the import-target rule of issue #769: a
// relative URL passes without a declaration, and a remote URL only names a
// host the declaration lists. Every other shape keeps the weight.
func TestStylesheetImportOrigins(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"protocol relative":    "@import url(//example.net/pull.css);\nbody { color: #222; }",
		"protocol quoted":      "@import '//example.net/pull.css';\nbody { color: #222; }",
		"https other host":     "@import url('https://example.net/pull.css');\nbody { color: #222; }",
		"http other host":      "@import url('http://example.net/pull.css');\nbody { color: #222; }",
		"scheme only":          "@import url('http:example.net');\nbody { color: #222; }",
		"collapsed slashes":    "@import url('https:///example.net/pull.css');\nbody { color: #222; }",
		"one slash":            "@import url('https:/example.net/pull.css');\nbody { color: #222; }",
		"userinfo host":        "@import url('https://fonts.example.com@example.net/pull.css');\nbody { color: #222; }",
		"at in path":           "@import url('https://***@example.net/x@fonts.example.com/y');\nbody { color: #222; }",
		"at in path string":    "@import 'https://***@example.net/x@fonts.example.com/y';\nbody { color: #222; }",
		"at in path relative":  "@import url('//user@example.net/x@fonts.example.com/y');\nbody { color: #222; }",
		"at in path slashes":   "@import url('https:////example.net/@fonts.example.com/y');\nbody { color: #222; }",
		"query before host":    "@import url('https://?@fonts.example.com/y');\nbody { color: #222; }",
		"percent host":         "@import url('https://fonts%2eexample%2ecom/pull.css');\nbody { color: #222; }",
		"ipv6 host":            "@import url('https://[2001:db8::1]/pull.css');\nbody { color: #222; }",
		"trailing dot host":    "@import url('https://fonts.example.com./pull.css');\nbody { color: #222; }",
		"subdomain of allowed": "@import url('https://cdn.fonts.example.com/pull.css');\nbody { color: #222; }",
		"allowed as suffix":    "@import url('https://notfonts.example.com/pull.css');\nbody { color: #222; }",
		"other scheme":         "@import url('ftp://fonts.example.com/pull.css');\nbody { color: #222; }",
		"empty target":         "@import url();\nbody { color: #222; }",
		"blank target":         "@import url(' ');\nbody { color: #222; }",
		"bare target":          "@import example.net;\nbody { color: #222; }",
		"import ends value":    "@import",
		"url unended":          "@import url('https://fonts.example.com/css'\nbody { color: #222; }",
		"remote then relative": "@import url('https://example.net/pull.css');\n@import url(/assets/fonts.css);\nbody { color: #222; }",
		"no url letters":       "@import 5;\nbody { color: #222; }",
		"url word no paren":    "@import urlx 'https://fonts.example.com/css';\nbody { color: #222; }",
	} {
		if isStylesheet(value, nil) {
			t.Errorf("%s: confirmed without a declaration: %q", name, value)
		}
		if isStylesheet(value, cssFontHosts) {
			t.Errorf("%s: confirmed with a declaration: %q", name, value)
		}
	}
	// The url() spellings of the same targets.
	for name, value := range map[string]string{
		"protocol relative": "@import url(//example.net/pull.css);",
		"https other host":  "@import url(https://example.net/pull.css);",
		"user at host":      "@import url(https://user@example.net/pull.css);",
		"port host":         "@import url(https://example.net:8443/pull.css);",
		"uppercase scheme":  "@import url(HTTPS://example.net/pull.css);",
	} {
		if isStylesheet(value, cssFontHosts) {
			t.Errorf("%s: confirmed with a declaration: %q", name, value)
		}
	}
}

// TestStylesheetLoadOrigins holds the load-target rule beyond @import: every
// url() token in the stylesheet, and every string inside an image function,
// names a relative URL or a host the declaration lists, or the weight stays.
func TestStylesheetLoadOrigins(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"background remote":        "@import url('https://fonts.example.com/css');\n.x { background: url(//example.net/pull.png); }",
		"background quoted remote": "@import url('https://fonts.example.com/css');\n.x { background: url('https://example.net/pull.png'); }",
		"background http":          "@import url('https://fonts.example.com/css');\n.x { background: url(http://example.net/pull.png); }",
		"font face remote":         "@import url('https://fonts.example.com/css');\n@font-face { font-family: 'X'; src: url(https://example.net/f.woff2); }",
		"cursor remote":            "@import url('https://fonts.example.com/css');\nbody { cursor: url(//example.net/c.png), auto; }",
		"list style remote":        "@import url('https://fonts.example.com/css');\nul { list-style-image: url('//example.net/b.png'); }",
		"border image remote":      "@import url('https://fonts.example.com/css');\n.x { border-image: url(//example.net/b.png) 30 fill; }",
		"content remote":           "@import url('https://fonts.example.com/css');\n.x::after { content: url(//example.net/c.png); }",
		"filter remote":            "@import url('https://fonts.example.com/css');\n.x { filter: url(//example.net/f.svg#f); }",
		"image set string remote":  "@import url('https://fonts.example.com/css');\n.x { background: image-set('//example.net/a.png' 1x); }",
		"image set member remote":  "@import url('https://fonts.example.com/css');\n.x { background: image-set(url(a.png) 1x, '//example.net/b.png' 2x); }",
		"webkit image set remote":  "@import url('https://fonts.example.com/css');\n.x { background: -webkit-image-set(url(//example.net/a.png) 1x); }",
		"image function remote":    "@import url('https://fonts.example.com/css');\n.x { background: image('//example.net/a.png'); }",
		"empty url token":          "@import url('https://fonts.example.com/css');\n.x { background: url(); }",
		"bare scheme":              "@import url('https://fonts.example.com/css');\n.x { background: url(https:); }",
		"nested import shape":      "@import url('https://fonts.example.com/css');\n@supports (background: url(//example.net/a.png)) { .x { background: inherit; } }",
	} {
		if isStylesheet(value, cssFontHosts) {
			t.Errorf("%s: confirmed an undeclared load: %q", name, value)
		}
	}
	for name, value := range map[string]string{
		"background relative":        "@import url('https://fonts.example.com/css');\n.x { background: url(/img/hero.jpg) no-repeat center; }",
		"background declared host":   "@import url('https://fonts.example.com/css');\n.x { background: url('https://fonts.example.com/hero.jpg'); }",
		"font face declared host":    "@import url('https://fonts.example.com/css');\n@font-face { font-family: 'X'; src: url(//fonts.example.com/f.woff2); }",
		"image set relative strings": "@import url('https://fonts.example.com/css');\n.x { background: image-set('/img/a.png' 1x, url(/img/a-hi.png) 2x); }",
		"image set declared host":    "@import url('https://fonts.example.com/css');\n.x { background: image-set(url(https://fonts.example.com/a.png) 1x); }",
		"filter fragment":            "@import url('https://fonts.example.com/css');\n.x { filter: url(#f); }",
		"word ending in url":         "@import url('https://fonts.example.com/css');\n.x { myurl(//example.net/a.png); }",
		"string beside image word":   "@import url('https://fonts.example.com/css');\n.x { content: 'image-set(//example.net/a.png)'; }",
	} {
		if !isStylesheet(value, cssFontHosts) {
			t.Errorf("%s: refused a declared or relative load: %q", name, value)
		}
	}
}

func TestStylesheetsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	off, offRuntime, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	// The theme fields are declared with the host their font imports name.
	declarations := append(append(
		themeDeclarations("css", "fonts.example.com"),
		themeDeclarations("custom_css", "fonts.example.com")...),
		fieldDeclaration{PathPrefix: "/admin/theme", Location: "json", FieldName: "theme.stylesheet", ContentType: themeCSSContentType, ImportHosts: []string{"fonts.example.com"}},
	)
	validJSON := "@import url('https://fonts.example.com/css');\\nbody { font-family: Inter, sans-serif; }"
	relativeJSON := "@import url(/assets/fonts.css);\\nbody { font-family: Inter, sans-serif; }"
	remote := "@import url(//example.net/pull.css);\nbody { color: #222; }"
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
		"relative undeclared": func() *http.Request {
			return proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape(cssRelativeSheet))
		},
		"image set relative": func() *http.Request {
			return proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape("@import url('https://fonts.example.com/css');\n.x { background: image-set('/img/a.png' 1x, url(/img/a-hi.png) 2x); }"))
		},
	}
	for name, request := range requests {
		if result, blocked := markupInspect(off, offRuntime, offOptions, request()); !blocked || !slices.Contains(result.RuleIDs, cssImportRule) || slices.Contains(result.ProseWaived, cssImportRule) {
			t.Errorf("%s off: the default behaviour must refuse it: blocked=%v ids=%v waived=%v", name, blocked, result.RuleIDs, result.ProseWaived)
		}
		result, blocked, _ := a.declared(t, runtime, options, declarations, request())
		if blocked || !slices.Equal(result.ProseWaived, []int{cssImportRule}) || !slices.Contains(result.RuleIDs, cssImportRule) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", name, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	for name, request := range map[string]func() *http.Request{
		"remote undeclared": func() *http.Request {
			return proseRequest("POST", "/admin/theme/preview", "css="+url.QueryEscape(remote))
		},
		"remote other field": func() *http.Request {
			return proseRequest("POST", "/admin/theme/custom-css", "style="+url.QueryEscape(remote))
		},
	} {
		result, blocked, _ := a.declared(t, runtime, options, declarations, request())
		if !blocked || !slices.Contains(result.RuleIDs, cssImportRule) || slices.Contains(result.ProseWaived, cssImportRule) {
			t.Errorf("%s: passed or waived 941170: blocked=%v ids=%v waived=%v", name, blocked, result.RuleIDs, result.ProseWaived)
		}
	}
	for name, request := range map[string]*http.Request{
		"second value":      proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape(cssThemeSheet)+"&css="+url.QueryEscape("@import url('javascript:alert(1)');")),
		"attack form":       proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape("@import url('https://fonts.example.com/css');\n.x { width: expression(alert(1)); }")),
		"other origin":      proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape("@import url('https://example.net/pull.css');\nbody { color: #222; }")),
		"plain remote":      proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape("@import url(//example.net/pull.css);")),
		"at in path":        proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape("@import url('https://***@example.net/x@fonts.example.com/y');\nbody { color: #222; }")),
		"unrelated field":   proseRequest("POST", "/admin/theme/custom-css", "style="+url.QueryEscape("@import url('https://fonts.example.com/css');\nbody { color: #222; }")),
		"background remote": proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape("@import url('https://fonts.example.com/css');\n.x { background: url(//example.net/pull.png); }")),
		"font face remote":  proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape("@import url('https://fonts.example.com/css');\n@font-face { font-family: 'X'; src: url(https://example.net/f.woff2); }")),
		"image set remote":  proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape("@import url('https://fonts.example.com/css');\n.x { background: image-set('//example.net/a.png' 1x); }")),
	} {
		result, blocked, _ := a.declared(t, runtime, options, declarations, request)
		if !blocked || slices.Contains(result.ProseWaived, cssImportRule) {
			t.Errorf("%s: passed or waived 941170: blocked=%v ids=%v waived=%v", name, blocked, result.RuleIDs, result.ProseWaived)
		}
	}
	for name, request := range map[string]*http.Request{
		"other field":   decodeRequest("POST", "/admin/theme/custom-css", "application/json", `{"css":"`+validJSON+`","note":"@import url('javascript:alert(1)');"}`, nil),
		"json second":   decodeRequest("POST", "/admin/theme/custom-css", "application/json", `{"css":"`+validJSON+`","theme":"@import url('javascript:alert(1)');"}`, nil),
		"relative json": decodeRequest("POST", "/admin/theme/custom-css", "application/json", `{"css":"`+relativeJSON+`","note":"@import url('//example.net/pull.css');"}`, nil),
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
		result, blocked, _ := a.declared(t, runtime, options, declarations, request)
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
	declarations := []fieldDeclaration{
		{PathPrefix: "/admin/theme", Location: "form", FieldName: "css", ContentType: themeCSSContentType, ImportHosts: []string{"fonts.example.com"}},
	}
	css := "@import url('https://fonts.example.com/css');\n.x { background: url(%64ata:text/css,body{color:red}); }"
	for name, query := range map[string]string{
		"second value": url.QueryEscape(cssThemeSheet) + "&css=" + url.QueryEscape(css),
		"first value":  url.QueryEscape(css) + "&css=" + url.QueryEscape(cssThemeSheet),
	} {
		request := proseRequest("POST", "/admin/theme/custom-css", "css="+query)
		result, blocked, _ := a.declared(t, runtime, options, declarations, request)
		if !blocked || !slices.Contains(result.RuleIDs, cssImportRule) {
			t.Errorf("%s: passed: blocked=%v ids=%v waived=%v", name, blocked, result.RuleIDs, result.ProseWaived)
		}
	}
	request := proseRequest("POST", "/admin/theme/custom-css", "css="+url.QueryEscape(cssThemeSheet)+"&css="+url.QueryEscape(cssThemeSheet))
	result, blocked, _ := a.declared(t, runtime, options, declarations, request)
	if blocked || !slices.Equal(result.ProseWaived, []int{cssImportRule}) {
		t.Errorf("plain pair: blocked=%v ids=%v waived=%v", blocked, result.RuleIDs, result.ProseWaived)
	}
}

func FuzzCSSStylesheets(f *testing.F) {
	for _, seed := range []string{cssThemeSheet, "@import url('https://fonts.example.com/css');", "@import 'https://fonts.example.com/theme.css';", "body { color: red; }", "@import url('javascript:alert(1)');", "@import url('\", \"/* x */", "@import url('https://fonts.example.com/css');\n.x { width: expression(alert(1)); }"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if isStylesheet(value, cssFontHosts) {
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
			if isStylesheet(attack, cssFontHosts) {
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
		"theme":         cssThemeSheet,
		"imports":       fill("@import url('https://fonts.example.com/css');\n", "@import url('https://fonts.example.com/css');\n", ""),
		"braces":        fill("@import url('https://fonts.example.com/css');\n", ".a{b:c;}\n", ""),
		"comments":      fill("@import url('https://fonts.example.com/css');\n", "/*comment*/", ""),
		"strings":       fill("@import url('https://fonts.example.com/css');\n", "a{b:\"xxxxxxxxxxxxxxxx\"}\n", ""),
		"spaces":        fill("@import url('https://fonts.example.com/css');\n", " ", ""),
		"angle":         fill("@import url('https://fonts.example.com/css');\n", "a", "") + "<",
		"javascript":    fill("@import url('https://fonts.example.com/css');\n", "javascrip ", "") + "t:",
		"expression":    fill("@import url('https://fonts.example.com/css');\n", "expressio ", "") + "n(",
		"open quote":    fill("@import url('https://fonts.example.com/css');\n", "a\"", ""),
		"open comment":  fill("@import url('https://fonts.example.com/css');\n", "/*", ""),
		"remote import": fill("@import url('//example.net/pull.css');\n", "@import url(//example.net/pull.css);\n", ""),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyStylesheets([]string{value}, cssFontHosts)
			}
		})
	}
}
