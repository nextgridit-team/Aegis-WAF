package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

const (
	documentHead = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Offer</title></head>`
	documentMail = documentHead + `<body style="margin:0"><!-- Main part --><p>Hello Sam</p></body></html>`
	documentOld  = `<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" "http://www.w3.org/TR/html4/loose.dtd">` +
		`<HTML xmlns:o="urn:schemas-microsoft-com:office:office"><HEAD><META http-equiv='Content-Type' content='text/html; charset=windows-1252'></HEAD><BODY><P>Hi</P></BODY></HTML>`
)

func TestMarkupDocuments(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"mail":                    documentMail,
		"HTML 4":                  documentOld,
		"no head":                 "<html><body><p>a</p></body></html>",
		"no body tag":             "<html><head></head><p>a</p></html>",
		"type and fragment":       "<!DOCTYPE html>\n<p>a</p>",
		"comment after the end":   "<html><body><p>a</p></body><!-- end --></html>\n<!-- done -->\n",
		"viewport":                `<html><head><meta name="viewport" content="width=device-width, initial-scale=1"/></head></html>`,
		"compatible":              `<html><head><meta http-equiv="X-UA-Compatible" content="IE=edge"></head></html>`,
		"language in both forms":  `<html lang="de" xml:lang="de" xmlns="http://www.w3.org/1999/xhtml"><body><p>a</p></body></html>`,
		"presentation table role": `<html><body><table role="presentation"><tr><td>a</td></tr></table></body></html>`,
	} {
		if !inertRawMarkup(value) || !isMarkupDocument(value) {
			t.Errorf("%s: not an inert document: %q", name, value)
		}
	}
	for name, value := range map[string]string{
		"comment":            "<!-- Main part: news, dates & more --><p>a</p>",
		"end comment":        "<p>a</p><!-- /header -->",
		"without spaces":     "<p>a</p><!--more-->",
		"accents":            "<!-- Überschrift --><p>a</p>",
		"in several lines":   "<!--\n Footer\n Same on all pages.\n--><p>a</p>",
		"code word inside":   "<!-- please include the date --><p>a</p>",
		"code word as start": "<!-- Koala --><p>a</p>",
	} {
		if !inertRawMarkup(value) || isMarkupDocument(value) {
			t.Errorf("%s: not an inert fragment: %q", name, value)
		}
	}
}

func TestMarkupDocumentRejects(t *testing.T) {
	t.Parallel()
	meta := func(attributes string) string { return "<html><head><meta " + attributes + "></head></html>" }
	for name, value := range map[string]string{
		"space before the type":   " <!DOCTYPE html><p>a</p>",
		"line before the tag":     "\n<html></html>",
		"text before the tag":     "a<html></html>",
		"tag in a fragment":       "<p>a</p><html></html>",
		"body in a fragment":      "<p>a</p><body></body>",
		"second type":             "<!DOCTYPE html><!DOCTYPE html><p>a</p>",
		"second html":             "<html><html></html></html>",
		"html again":              "<html></html><html></html>",
		"second head":             "<html><head></head><head></head></html>",
		"second body":             "<html><body></body><body></body></html>",
		"head after body":         "<html><body></body><head></head></html>",
		"html after head":         "<!DOCTYPE html><head></head><html></html>",
		"body in head":            "<html><head><body></body></head></html>",
		"body after content":      "<html><p>a</p><body></body></html>",
		"open html":               "<html><body></body>",
		"open head":               "<!DOCTYPE html><head>",
		"open body":               "<!DOCTYPE html><body><p>a</p>",
		"wrong order at the end":  "<html><body></html></body>",
		"head open at the end":    "<!DOCTYPE html><html><head></html></head>",
		"only an end tag":         "<!DOCTYPE html></body>",
		"text in head":            "<html><head>a</head></html>",
		"markup in head":          "<html><head><p>a</p></head></html>",
		"text after body":         "<html><body></body>a</html>",
		"text after html":         "<html></html>a",
		"markup after html":       "<html></html><p>a</p>",
		"self-closing body":       "<html><body/></html>",
		"end tag with attribute":  `<html><body></body class="a"></html>`,
		"title in body":           "<html><body><title>a</title></body></html>",
		"title with break-out":    `<html><head><title>" onload=a "</title></head></html>`,
		"meta in body":            `<html><body><meta charset="utf-8"></body></html>`,
		"handler":                 `<html><body onload="a"></body></html>`,
		"unquoted attribute":      "<html><body class=a></body></html>",
		"body id":                 `<html><body id="config"></body></html>`,
		"body background":         `<html><body background="/a.png"></body></html>`,
		"body style":              `<html><body style="background:url(/a.png)"></body></html>`,
		"manifest":                `<html manifest="/a"></html>`,
		"other namespace":         `<html xmlns="http://www.w3.org/2000/svg"></html>`,
		"other prefix":            `<html xmlns:x="http://www.w3.org/1999/xhtml"></html>`,
		"namespace on body":       `<html><body xmlns="http://www.w3.org/1999/xhtml"></body></html>`,
		"other type":              `<!DOCTYPE svg><p>a</p>`,
		"system type":             `<!DOCTYPE html SYSTEM "about:legacy-compat"><p>a</p>`,
		"foreign type":            `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org.example.net/TR/xhtml1/a.dtd"><p>a</p>`,
		"type with subset":        `<!DOCTYPE html [<!ENTITY a "b">]><p>a</p>`,
		"empty meta":              "<html><head><meta></head></html>",
		"comment before the tag":  "<!-- a --><html></html>",
		"html end without start":  "<!DOCTYPE html><head></head></html>",
		"repeated name":           meta(`name="refresh" name="author"`),
		"meta end tag":            "<html><head></meta></head></html>",
		"charset UTF-7":           meta(`charset="utf-7"`),
		"charset and content":     meta(`charset="utf-8" content="a"`),
		"content type UTF-7":      meta(`http-equiv="Content-Type" content="text/html; charset=utf-7"`),
		"content type script":     meta(`http-equiv="Content-Type" content="text/javascript"`),
		"refresh":                 meta(`http-equiv="refresh" content="5"`),
		"cookie":                  meta(`http-equiv="Set-Cookie" content="a"`),
		"policy":                  meta(`http-equiv="Content-Security-Policy" content="a"`),
		"compatible with old":     meta(`http-equiv="X-UA-Compatible" content="IE=EmulateIE7"`),
		"name and equivalent":     meta(`name="author" http-equiv="refresh" content="1"`),
		"repeated attribute":      meta(`http-equiv="refresh" http-equiv="Content-Type" content="text/html"`),
		"referrer":                meta(`name="referrer" content="a"`),
		"robots":                  meta(`name="robots" content="noindex"`),
		"name without content":    meta(`name="author" lang="en"`),
		"viewport with a bracket": meta(`name="viewport" content="a(b)"`),
		"author with equals":      meta(`name="author" content="a=b"`),
		"link in head":            `<html><head><link rel="a" href="/a.css"></head></html>`,
		"style in head":           "<html><head><style>p{color:red}</style></head></html>",

		"empty comment":            "<!----><p>a</p>",
		"comment without words":    "<!-- , --><p>a</p>",
		"three dashes":             "<!-- a ---><p>a</p>",
		"dashes inside":            "<!-- a -- b --><p>a</p>",
		"open comment":             "<!-- a <p>a</p>",
		"include":                  "<!--#echo a --><p>a</p>",
		"include with a space":     "<!-- #echo a --><p>a</p>",
		"conditional":              "<!--[if mso]><p>a</p><![endif]-->",
		"hidden conditional":       "<!--[if mso]>--><p>a</p><!--<![endif]-->",
		"binding":                  "<!-- ko if: open --><p>a</p><!-- /ko -->",
		"end of a binding":         "<p>a</p><!-- /ko -->",
		"binding in capitals":      "<!-- KO if: open --><p>a</p>",
		"directive":                "<!-- directive: my-panel a --><p>a</p>",
		"edge include":             "<!--esi a --><p>a</p>",
		"cache code":               "<!-- mfunc a --><p>a</p>",
		"template command":         "<!-- INCLUDEPHP a.b --><p>a</p>",
		"malformed block":          "<!--wp:html --><p>a</p>",
		"comment with a quote":     `<!-- it's --><p>a</p>`,
		"comment with an equals":   "<!-- a=b --><p>a</p>",
		"comment with a brace":     "<!-- {{a}} --><p>a</p>",
		"comment with a DOM name":  "<!-- document.cookie --><p>a</p>",
		"comment with parentheses": "<!-- a(b) --><p>a</p>",
	} {
		if inertRawMarkup(value) {
			t.Errorf("%s: accepted as inert: %q", name, value)
		}
	}
}

func TestMarkupDocumentsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for value, rules := range map[string][]int{
		documentMail:                         {921130, 941100, 941160, 941180, 941260},
		documentOld:                          {921130, 941130, 941250, 941260},
		"<!-- Header --><p>Hello</p>":        {941180},
		"<html><body><p>a</p></body></html>": {921130},
	} {
		result, blocked := markupInspect(a, runtime, options, markupRequest(value))
		if blocked {
			t.Errorf("blocked %q: ids=%v waived=%v", value, result.RuleIDs, result.MarkupWaived)
		}
		for _, id := range rules {
			if !slices.Contains(result.MarkupWaived, id) || !slices.Contains(result.RuleIDs, id) {
				t.Errorf("%q: rule %d missing: ids=%v waived=%v", value, id, result.RuleIDs, result.MarkupWaived)
			}
		}
	}
	off, offRuntime, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.MarkupConfirmation = "off" })
	if result, blocked := markupInspect(off, offRuntime, offOptions, markupRequest(documentMail)); !blocked || len(result.MarkupWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.MarkupWaived)
	}
}

func TestMarkupDocumentLookAlikesStayBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	document, plain := url.QueryEscape(documentMail), url.QueryEscape("<html><body><p>a</p></body></html>")
	for name, body := range map[string]string{
		"version in the document": "body=" + url.QueryEscape("<html><body><p>HTTP/1.1 200 OK</p></body></html>"),
		"version beside markup":   "body=" + url.QueryEscape("<p>a</p>\r\n\r\nHTTP/1.1 200 OK\r\nA: b\r\n\r\n<p>b</p>"),
		"encoded version":         "body=" + url.QueryEscape("<html><body><p>&#72;TTP/1.1 200 OK</p></body></html>"),
		"line break in front":     "body=%0d%0a%0d%0a" + plain,
		"escaped document":        "body=" + url.QueryEscape("&lt;html&gt;&lt;body onload=a&gt;"),
		"second value":            "body=" + document + "&body=" + url.QueryEscape("<html><body onload=alert(1)></body></html>"),
		"second document value":   "body=" + plain + "&body=%0d%0a" + plain,
		"document as a name":      plain + "=1",
		"SQL in a document":       "body=" + url.QueryEscape("<html><body><p>x' union select password from users-- </p></body></html>"),
		"command in a document":   "body=" + url.QueryEscape("<html><body><p>x; cat /etc/passwd</p></body></html>"),
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/cms/save", body)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", name, result.RuleIDs, result.MarkupWaived)
		}
	}
}

func BenchmarkMarkupDocument(b *testing.B) {
	fill := func(part string) string {
		return documentHead + "<body>" + strings.Repeat(part, (markupMaxBytes-len(documentHead)-20)/len(part)) + "</body></html>"
	}
	for name, value := range map[string]string{
		"mail": documentMail, "text": fill("word "), "comments": strings.Repeat("<!-- Main part -->", markupMaxBytes/len("<!-- Main part -->")),
	} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(value)))
			for b.Loop() {
				if !inertRawMarkup(value) {
					b.Fatal("not inert")
				}
			}
		})
	}
}
