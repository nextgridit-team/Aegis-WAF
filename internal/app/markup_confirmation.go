package app

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	libinjection "github.com/corazawaf/libinjection-go"
)

// Inert-markup confirmation (issue #231). CRS scores ordinary editor output as
// XSS: any style attribute (941100, libinjection), any <img>, <section style>
// or similar tag (941160) and any HTML comment (941180), so CMS saves block at
// the default threshold. With markup confirmation on, the weight of those three
// rules on a request argument is not counted when the whole value is proven
// inert by a strict allowlist parser.
//
// The proof is by construction, not by resemblance. Every tag, attribute, URL
// and style declaration must be on a list of forms that cannot run script,
// load active content, submit data or cover the page, and every byte must
// belong to such a tag, to a comment without code or to plain text. Anything
// the parser does not recognise is not inert, and its weight counts.
//
// Two forms of each value must be inert: the raw argument the application
// receives, and the text the rule matched after its CRS transformations. An
// encoded payload the transformations reveal therefore still counts. Every
// other rule, including script tags (941110), event handlers (941120) and
// script URLs (941170, 941210), always counts on these values too.

const (
	// markupMaxBytes bounds the values parsed; longer values always count.
	markupMaxBytes = 64 << 10
	// markupMaxTokens bounds the tags, comments and text runs in one value.
	markupMaxTokens = 4000
)

// markupWaivedRules is the fixed set whose weight can be removed.
var markupWaivedRules = map[int]bool{941100: true, 941160: true, 941180: true}

// markupElements are the elements that only structure or style text, plus img.
var markupElements = markupSet(`a abbr article b blockquote br caption cite code col colgroup dd del div dl dt em
	figcaption figure footer h1 h2 h3 h4 h5 h6 header hr i img ins kbd li mark ol p pre q s section small span
	strong sub sup table tbody td tfoot th thead time tr u ul`)

// markupStyles are the style properties that change how text looks but cannot
// load anything or place an element over the rest of the page.
var markupStyles = markupSet(`background background-color border border-bottom border-collapse border-color
	border-left border-radius border-right border-spacing border-style border-top border-width color display
	float font font-family font-size font-style font-weight height letter-spacing line-height list-style
	list-style-type margin margin-bottom margin-left margin-right margin-top max-height max-width min-height
	min-width padding padding-bottom padding-left padding-right padding-top text-align text-decoration
	text-indent text-transform vertical-align white-space width word-break`)

// markupHeadings may carry an id, for links within a page. On other elements
// an id can shadow a script global with attacker-chosen content (DOM
// clobbering), so it is not inert there.
var markupHeadings = markupSet("h1 h2 h3 h4 h5 h6")

var (
	markupTag = regexp.MustCompile(`^<(/?)([A-Za-z][A-Za-z0-9]*)((?:\s+[A-Za-z-]+=(?:"[^"<>]*"|'[^'<>]*'))*)\s*(/?)>`)
	// markupAttribute splits the attribute text markupTag has validated.
	markupAttribute = regexp.MustCompile(`([A-Za-z-]+)=(?:"([^"]*)"|'([^']*)')`)
	markupBlock     = regexp.MustCompile(`^<!--\s+/?wp:[a-z][a-z0-9_/-]*(?:\s+\{[^<>=]*\})?\s+/?-->`)
	// markupScript finds the DOM names 941180 lists besides the comment opener;
	// a value that has one is never inert.
	markupScript = regexp.MustCompile(`(?i)\b(?:document|window)\s*\.\s*[a-z]|\.(?:parentnode|innerhtml)|-moz-binding|<!\[cdata\[`)

	markupName   = regexp.MustCompile(`^[\w\s/.-]*$`)
	markupSize   = regexp.MustCompile(`^\d{1,5}(?:px|%)?$`)
	markupColor  = regexp.MustCompile(`^#?[0-9A-Za-z]{1,20}$`)
	markupLink   = regexp.MustCompile(`^(?:(?i:https?)://[\w.-]+(?::\d{1,5})?(?:[/?#][\w.~:/?#@&+,;=%-]*)?|mailto:[\w.+-]+@[\w.-]+|/(?:[\w.~?#@&+,;=%-][\w.~:/?#@&+,;=%-]*)?|#[\w.-]*)$`)
	markupImage  = regexp.MustCompile(`^(?:(?i:https?)://[\w.-]+(?::\d{1,5})?)?/[\w.-][\w./~%@+,-]*\.(?i:png|jpe?g|gif|webp|avif|bmp|svg)$`)
	markupDesign = regexp.MustCompile(`^(?:[\w\s#%.,'"-]|(?i:rgba?|hsla?)\([\d\s.,%]+\))+(?:!\s*important)?$`)
	// markupNegative finds a negative length, which could move an element over
	// others.
	markupNegative = regexp.MustCompile(`(?:^|[\s,])-\s*[\d.]`)
)

// markupAttributes maps each allowed attribute to the check its value must
// pass. href, src and id also depend on the element (markupAttributeInert).
var markupAttributes = map[string]func(string) bool{
	"align": markupName.MatchString, "alt": markupPlain, "bgcolor": markupColor.MatchString,
	"border": markupSize.MatchString, "cellpadding": markupSize.MatchString, "cellspacing": markupSize.MatchString,
	"class": markupName.MatchString, "colspan": markupSize.MatchString, "decoding": markupName.MatchString,
	"dir": markupName.MatchString, "height": markupSize.MatchString, "href": markupLink.MatchString,
	"id": markupName.MatchString, "lang": markupName.MatchString, "loading": markupName.MatchString,
	"rel": markupName.MatchString, "role": markupName.MatchString, "rowspan": markupSize.MatchString, "span": markupSize.MatchString,
	"src": markupImage.MatchString, "start": markupSize.MatchString, "style": markupStyle,
	"target": markupName.MatchString, "title": markupPlain, "valign": markupName.MatchString,
	"width": markupSize.MatchString,
}

func markupSet(names string) map[string]bool {
	set := map[string]bool{}
	for _, name := range strings.Fields(names) {
		set[name] = true
	}
	return set
}

// markupText reports whether a run of text has no way out of the text: no
// stray angle bracket, no quote together with "=" (an attribute break-out),
// and nothing libinjection classifies as XSS in any HTML context.
func markupText(text string) bool {
	if strings.ContainsAny(text, "<>") {
		return false
	}
	if strings.ContainsAny(text, `"'`) && strings.Contains(text, "=") {
		return false
	}
	return !libinjection.IsXSS(text)
}

// markupPlain checks a free-text attribute value.
func markupPlain(value string) bool {
	return !strings.Contains(value, "=") && markupText(value)
}

// markupStyle reports whether every declaration of a style attribute sets a
// listed property to a plain value.
func markupStyle(style string) bool {
	for _, declaration := range strings.Split(style, ";") {
		if strings.TrimSpace(declaration) == "" {
			continue
		}
		name, value, found := strings.Cut(declaration, ":")
		value = strings.TrimSpace(value)
		if !found || !markupStyles[strings.ToLower(strings.TrimSpace(name))] {
			return false
		}
		if !markupDesign.MatchString(value) || markupNegative.MatchString(value) {
			return false
		}
	}
	return true
}

// markupAttributeInert checks one attribute of an allowed element.
func markupAttributeInert(element, name, value string) bool {
	check := markupAttributes[name]
	if check == nil {
		return false
	}
	switch name {
	case "href":
		if element != "a" {
			return false
		}
	case "src":
		if element != "img" {
			return false
		}
	case "id":
		if !markupHeadings[element] {
			return false
		}
	}
	return check(value)
}

// markupComment returns the length of the WordPress block comment or the
// comment of plain words at the start of text, or 0 when there is none.
func markupComment(text string) int {
	comment := markupBlock.FindString(text)
	if comment == "" {
		return markupPlainComment(text)
	}
	if strings.Contains(comment[len("<!--"):len(comment)-len("-->")], "--") {
		return 0
	}
	return len(comment)
}

// markupToken returns the length of the inert tag or comment at the start
// of text, or 0 when there is none.
func markupToken(text string) int {
	if strings.HasPrefix(text, "<!--") {
		return markupComment(text)
	}
	tag := markupTag.FindStringSubmatch(text)
	if tag == nil {
		return 0
	}
	element := strings.ToLower(tag[2])
	closing, decorated := tag[1] != "", tag[3] != "" || tag[4] != ""
	if !markupElements[element] || closing && decorated {
		return 0
	}
	for _, attribute := range markupAttribute.FindAllStringSubmatch(tag[3], -1) {
		if !markupAttributeInert(element, strings.ToLower(attribute[1]), attribute[2]+attribute[3]) {
			return 0
		}
	}
	return len(tag[0])
}

// markupRun returns the length of the inert text at the start of a non-empty
// value, up to the next "<", or 0 when it is not inert.
func markupRun(text string) int {
	length := strings.IndexByte(text, '<')
	if length < 0 {
		length = len(text)
	}
	if !markupText(text[:length]) {
		return 0
	}
	return length
}

// inertMarkup reports whether a value consists only of allowlisted markup and
// plain text, with at least one tag or comment, within the bounds.
func inertMarkup(value string) bool {
	_, inert := parseMarkup(value)
	return inert
}

// parseMarkup reports whether a value is inert, and the document tags in it.
func parseMarkup(value string) (document markupDocument, inert bool) {
	if len(value) > markupMaxBytes || strings.ContainsAny(value, "\\`") || markupScript.MatchString(value) {
		return document, false
	}
	for rest, tokens := value, 0; rest != ""; tokens++ {
		length := document.next(rest)
		if length == 0 || tokens == markupMaxTokens {
			return document, false
		}
		rest = rest[length:]
	}
	// Every "<" that got here opened an inert tag or comment.
	return document, document.complete() && strings.Contains(value, "<")
}

// inertRawMarkup is inertMarkup for a value as the application receives it:
// also valid UTF-8 without control characters other than tab and line breaks.
func inertRawMarkup(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < ' ' && r != '\t' && r != '\n' && r != '\r' || r == 0x7f {
			return false
		}
	}
	return inertMarkup(value)
}

// markupArguments remembers, per request, whether all raw values of an
// argument name are inert. Each value is parsed once however many hits it has,
// so repeating a parameter cannot multiply the work.
type markupArguments map[string]bool

// inert reports whether every raw value of the matched argument, and the
// transformed text the rule matched, are inert. Values that Aegis adds as
// arguments (headers, URL path segments) and other variables never are.
func (m markupArguments) inert(state plugintypes.TransactionState, data types.MatchData) bool {
	name, key := data.Variable().Name(), data.Key()
	if name != "ARGS" && name != "ARGS_GET" && name != "ARGS_POST" {
		return false
	}
	if strings.HasPrefix(key, "header.") || strings.HasPrefix(key, "path.") {
		return false
	}
	id := name + ":" + key
	verdict, known := m[id]
	if !known {
		keyed, ok := state.Collection(data.Variable()).(collection.Keyed)
		verdict = ok && allInertMarkup(keyed.Get(key))
		m[id] = verdict
	}
	return verdict && inertMarkup(data.Value())
}

func allInertMarkup(values []string) bool {
	for _, value := range values {
		if !inertRawMarkup(value) {
			return false
		}
	}
	return len(values) > 0
}

// waiveMarkup removes the weight of one matched value when markup confirmation
// claims it, and reports whether it did. A value the operator declared as rich
// text is left to that waiver, so the evidence keeps naming the declaration.
func (w *waiverContext) waiveMarkup(state plugintypes.TransactionState, id int, data types.MatchData, weight int) bool {
	if !w.modes.markup || !markupWaivedRules[id] && !documentRules[id] {
		return false
	}
	if richTextWaivedRules[id] && richTextArgument(state, w.modes.richText, data) {
		return false
	}
	if !w.arguments.inert(state, data) || documentRules[id] && !isMarkupDocument(data.Value()) {
		return false
	}
	w.removed += weight
	w.markup.add(id)
	return true
}

// normalizeMarkupConfirmation defaults the option to on and rejects values
// other than on and off.
func normalizeMarkupConfirmation(value string) (string, error) {
	switch value {
	case "":
		return "on", nil
	case "on", "off":
		return value, nil
	}
	return value, invalid("markup confirmation must be on or off")
}

// appliesThreshold reports whether Aegis has to apply the inbound threshold
// itself because at least one waiver family can remove weight.
func (o managedSignatureOptions) appliesThreshold() bool {
	return o.ProseConfirmation == "on" || o.GraphQLConfirmation == "on" ||
		o.MarkupConfirmation == "on" || o.UploadNames == "on" ||
		o.ImageConfirmation == "on" || o.TemplateConfirmation == "on" ||
		o.ODataConfirmation == "on" ||
		o.DomainConfirmation == "on" || o.Declarations != "off"
}

// markup confirmation options (#405: moved from normalizeManagedSignatures;
// the body is unchanged, the option struct is now taken by pointer).
func normalizeMarkupOptions(o *managedSignatureOptions) error {
	v, e := normalizeMarkupConfirmation(o.MarkupConfirmation)
	if e != nil {
		return e
	}
	o.MarkupConfirmation = v
	return nil
}

func init() { registerOptionNormaliser(normalizeMarkupOptions) }
