package app

import (
	"regexp"
	"slices"
	"strings"
)

// Complete documents and comments (issue #311), part of markup confirmation.
// Mail, page and report editors save whole HTML documents and leave comments
// in the text. The parser of markup_confirmation.go accepts them when the
// document tags come in their order, each at most once and closed again, with
// attributes that only describe the document, and when a comment holds nothing
// but words.

// documentRules match the tags of a complete document: <html> and <meta>
// (921130, response splitting), XHTML names (941130) and the attributes of
// <meta> (941250, 941260). Their weight is removed only on such documents.
var documentRules = map[int]bool{splittingRule: true, 941130: true, 941250: true, 941260: true}

const (
	documentCharset = `(?:utf-8|us-ascii|iso-8859-1|windows-1252)`
	documentQuoted  = `((?:\s+[a-z][a-z:-]*=(?:"[^"<>]*"|'[^'<>]*'))*)`
	documentDTD     = `(?:x?html|rec-html)[\w./-]*`
)

var (
	documentType = regexp.MustCompile(`(?i)^<!doctype\s+html(?:\s+public\s+"-//w3c//dtd x?html [\w. ]*//en"(?:\s+"https?://www\.w3\.org/tr/` + documentDTD + `\.dtd")?)?\s*>`)
	// documentTag is <html>, <head> or <body> with quoted attributes, or one of
	// their end tags.
	documentTag       = regexp.MustCompile(`(?i)^<(?:(html|head|body)` + documentQuoted + `|(/(?:html|head|body)))\s*>`)
	documentMetaTag   = regexp.MustCompile(`(?i)^<meta` + documentQuoted + `\s*/?>`)
	documentAttribute = regexp.MustCompile(`([A-Za-z][A-Za-z:-]*)=(?:"([^"]*)"|'([^']*)')`)
	documentTitle     = regexp.MustCompile(`(?i)^<title>([^<>]*)</title\s*>`)
	documentNamespace = regexp.MustCompile(`(?i)^(?:http://www\.w3\.org/(?:1999/xhtml|tr/rec-html40)|urn:schemas-microsoft-com:(?:vml|office:(?:office|word)))$`)
	documentPrefix    = regexp.MustCompile(`^xmlns(?::[vow])?$`)

	documentCharsetName = regexp.MustCompile(`(?i)^` + documentCharset + `$`)
	documentContentType = regexp.MustCompile(`(?i)^text/html(?:;\s*charset=` + documentCharset + `)?$`)
	documentCompatible  = regexp.MustCompile(`(?i)^ie=(?:edge|\d{1,2})$`)
	documentViewport    = regexp.MustCompile(`^[\w\s=.,;-]*$`)

	// commentWords is a comment of words. Quotes, brackets, "=", "#" and other
	// characters that programs give a meaning in comments are not accepted.
	commentWords = regexp.MustCompile(`^<!--(\s*/?\s*([\p{L}\p{N}]+)[\p{L}\p{N}\s.,:;/_&!?-]*)-->`)
	// commentCode lists the first words of comments that programs execute:
	// Knockout and AngularJS bindings, edge-side includes, page-cache code and
	// template commands. Malformed WordPress blocks are not text either.
	commentCode = markupSet(`ko directive esi mfunc mclude dynamic tmpl include includephp includejs includecss php exec wp`)
)

// markupPlainComment returns the length of the comment of plain words at the
// start of text, or 0 when there is none.
func markupPlainComment(text string) int {
	comment := commentWords.FindStringSubmatch(text)
	if comment == nil || commentCode[strings.ToLower(comment[2])] {
		return 0
	}
	if strings.Contains(comment[1], "--") || strings.HasSuffix(comment[1], "-") || !markupText(comment[1]) {
		return 0
	}
	return len(comment[0])
}

// documentStage is the last document tag seen.
type documentStage int

const (
	stageStart documentStage = iota
	stageType
	stageHTML
	stageHead
	stageHeadEnd
	stageBody
	stageBodyEnd
	stageHTMLEnd
)

// documentStep is the stage a tag leads to and the stages it may follow.
type documentStep struct {
	to   documentStage
	from []documentStage
}

var documentSteps = map[string]documentStep{
	"html":  {stageHTML, []documentStage{stageStart, stageType}},
	"head":  {stageHead, []documentStage{stageStart, stageType, stageHTML}},
	"/head": {stageHeadEnd, []documentStage{stageHead}},
	"body":  {stageBody, []documentStage{stageStart, stageType, stageHTML, stageHeadEnd}},
	"/body": {stageBodyEnd, []documentStage{stageBody}},
	"/html": {stageHTMLEnd, []documentStage{stageHTML, stageHeadEnd, stageBodyEnd}},
}

// markupDocument follows the document tags of one value.
type markupDocument struct {
	stage documentStage
	html  bool // <html> was opened
	// content is set by text or markup outside of <body>. No part can be
	// opened after it, so a value is a document from its first byte or not
	// at all.
	content bool
}

// complete reports whether every part that was opened is closed.
func (d *markupDocument) complete() bool {
	if d.html {
		return d.stage == stageHTMLEnd
	}
	return d.stage != stageHead && d.stage != stageBody
}

// next returns the length of the inert token at the start of rest, or 0 when
// there is none. White space and comments may stand anywhere in a document.
func (d *markupDocument) next(rest string) int {
	var length int
	var neutral bool
	if rest[0] == '<' {
		length, neutral = markupToken(rest), strings.HasPrefix(rest, "<!--")
	} else {
		length = markupRun(rest)
		neutral = strings.TrimSpace(rest[:length]) == ""
	}
	if length == 0 {
		return d.tag(rest)
	}
	if neutral && d.stage != stageStart {
		return length
	}
	d.content = d.content || d.stage != stageBody
	if slices.Contains([]documentStage{stageHead, stageBodyEnd, stageHTMLEnd}, d.stage) {
		return 0
	}
	return length
}

// tag returns the length of the document tag at the start of rest, or 0 when
// there is none or it is out of order.
func (d *markupDocument) tag(rest string) int {
	if d.stage == stageHead {
		if length := headTag(rest); length > 0 {
			return length
		}
	}
	if d.stage == stageStart && !d.content {
		if length := len(documentType.FindString(rest)); length > 0 {
			d.stage = stageType
			return length
		}
	}
	tag := documentTag.FindStringSubmatch(rest)
	if tag == nil {
		return 0
	}
	name := strings.ToLower(tag[1] + tag[3])
	if !documentAttributes(name, tag[2]) || !d.step(name) {
		return 0
	}
	return len(tag[0])
}

// step moves to the stage of a tag when the order allows it.
func (d *markupDocument) step(name string) bool {
	step, end := documentSteps[name], strings.HasPrefix(name, "/")
	if !slices.Contains(step.from, d.stage) || !end && d.content || name == "/html" && !d.html {
		return false
	}
	d.html = d.html || name == "html"
	d.stage = step.to
	return true
}

// headTag returns the length of the title or the harmless <meta> tag at the
// start of text, or 0 when there is none.
func headTag(text string) int {
	if title := documentTitle.FindStringSubmatch(text); title != nil && markupText(title[1]) {
		return len(title[0])
	}
	if meta := documentMetaTag.FindStringSubmatch(text); meta != nil && documentMeta(meta[1]) {
		return len(meta[0])
	}
	return 0
}

// documentAttributes checks the attributes of <html>, <head> and <body>:
// namespaces on <html>, and what markup confirmation allows on a paragraph.
func documentAttributes(element, attributes string) bool {
	for _, attribute := range documentAttribute.FindAllStringSubmatch(attributes, -1) {
		name, value := strings.ToLower(attribute[1]), attribute[2]+attribute[3]
		if element == "html" && documentPrefix.MatchString(name) && documentNamespace.MatchString(value) {
			continue
		}
		if name == "xml:lang" {
			name = "lang"
		}
		if !markupAttributeInert("p", name, value) {
			return false
		}
	}
	return true
}

// documentMetaValues maps the accepted <meta> declarations to the check their
// content must pass. A refresh, a cookie, a policy and names that steer
// browsers or search engines are not among them.
var documentMetaValues = map[string]func(string) bool{
	"http-equiv=content-type":                   documentContentType.MatchString,
	"http-equiv=x-ua-compatible":                documentCompatible.MatchString,
	"name=viewport":                             documentViewport.MatchString,
	"name=format-detection":                     documentViewport.MatchString,
	"name=x-apple-disable-message-reformatting": documentViewport.MatchString,
	"name=description":                          markupPlain,
	"name=author":                               markupPlain,
	"name=generator":                            markupPlain,
	"name=keywords":                             markupPlain,
	"name=color-scheme":                         markupPlain,
	"name=supported-color-schemes":              markupPlain,
}

// documentMeta reports whether a <meta> tag has only an ASCII-compatible
// charset, or one accepted declaration followed or preceded by its content.
func documentMeta(attributes string) bool {
	var declaration, content string
	hasContent := false
	found := documentAttribute.FindAllStringSubmatch(attributes, -1)
	for _, attribute := range found {
		name, value := strings.ToLower(attribute[1]), attribute[2]+attribute[3]
		if name == "content" {
			content, hasContent = value, true
		} else {
			declaration = name + "=" + strings.ToLower(value)
		}
	}
	if charset, ok := strings.CutPrefix(declaration, "charset="); ok {
		return len(found) == 1 && documentCharsetName.MatchString(charset)
	}
	check := documentMetaValues[declaration]
	return check != nil && len(found) == 2 && hasContent && check(content)
}

// isMarkupDocument reports whether a value is an inert complete document. A
// value that also mentions an HTTP version is not: response splitting puts a
// status line and a document into one value.
func isMarkupDocument(value string) bool {
	document, inert := parseMarkup(value)
	return inert && document.stage != stageStart && !versionMention.MatchString(value)
}
