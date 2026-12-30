package app

import (
	"bytes"
	"errors"
	"html"
	"io"
	"net/url"
	"strings"

	xhtml "golang.org/x/net/html"
)

// HTML form honeypot scanning (issue #373): the injector adds one hidden input
// to complete, static, same-application POST forms on an eligible page. It
// works on the response bytes through the HTML tokenizer so every untouched
// byte stays identical; any form whose shape is uncertain stays unchanged.

// honeypotForm is one complete <form> element found in the page source.
type honeypotForm struct {
	closeOffset int
	method      string
	action      string
	enctype     string
	names       map[string]bool
	invalid     bool
	sensitive   bool
}

// honeypotSensitiveAutofill names the autocomplete tokens that mark sign-in or
// payment fields; such forms stay unchanged.
var honeypotSensitiveAutofill = map[string]bool{
	"current-password": true, "new-password": true, "one-time-code": true,
	"username": true, "cc-number": true, "cc-csc": true, "cc-exp": true,
	"cc-exp-month": true, "cc-exp-year": true, "cc-name": true, "cc-type": true,
}

// honeypotSensitiveNameParts are compact name/id substrings that mark sign-in
// or payment form controls; a hit skips the form, so the list errs on the side
// of leaving a form unchanged.
var honeypotSensitiveNameParts = []string{
	"password", "passwd", "passphrase", "passcode", "pwd", "username", "userid",
	"login", "signin", "one-time", "onetime", "otp", "twofactor", "2fa", "mfa",
	"cvv", "cvc", "cvv2", "cardnumber", "cardnum", "ccnum", "creditcard",
	"cardcode", "cardexp", "expmonth", "expyear", "iban",
}

// honeypotScan is the tokenizer walk's state across one page.
type honeypotScan struct {
	z             *xhtml.Tokenizer
	offset        int
	stack         []*honeypotForm
	complete      []honeypotForm
	templateDepth int
	noscriptDepth int
	foreignDepth  int
	uncertain     bool
}

// opaque reports whether the scanner is inside template, noscript, SVG or
// MathML content, where a <form> tag is not a static HTML form.
func (s *honeypotScan) opaque() bool {
	return s.templateDepth > 0 || s.noscriptDepth > 0 || s.foreignDepth > 0
}

// injectHoneypotFields adds the hidden field to eligible forms in body. It
// returns the updated bytes and changed=true only when at least one form was
// changed; ok=false means the page's form structure is not certain and the
// caller must send the original page. The request host and port select the
// forms that post to the same application. The result is bounded to
// maxHoneypotForms fields per page.
func injectHoneypotFields(body []byte, name, host, port string) ([]byte, bool, bool) {
	if lastBodyCloseIndex(body) < 0 {
		return nil, false, false
	}
	forms, ok := scanHoneypotForms(body)
	if !ok {
		return nil, false, false
	}
	offsets := honeypotInsertionOffsets(forms, name, host, port)
	if len(offsets) == 0 {
		return body, false, true
	}
	return spliceHoneypotFields(body, offsets, honeypotFieldMarkup(name)), true, true
}

// scanHoneypotForms tokenizes the page and collects complete form elements.
// It reports false when the page carries a base URL, a template construct or
// another shape that makes form targeting uncertain.
func scanHoneypotForms(body []byte) ([]honeypotForm, bool) {
	s := &honeypotScan{z: xhtml.NewTokenizer(bytes.NewReader(body))}
	for {
		tt := s.z.Next()
		raw := s.z.Raw()
		start := s.offset
		s.offset += len(raw)
		if tt == xhtml.ErrorToken {
			if errors.Is(s.z.Err(), io.EOF) && !s.uncertain && s.templateDepth == 0 {
				return s.complete, true
			}
			return nil, false
		}
		token := s.z.Token()
		if !s.consume(tt, token, start) {
			return nil, false
		}
	}
}

// consume applies one token to the scan state; false means the page shape is
// too uncertain to target forms.
func (s *honeypotScan) consume(tt xhtml.TokenType, token xhtml.Token, start int) bool {
	name := strings.ToLower(token.Data)
	if tt == xhtml.StartTagToken || tt == xhtml.SelfClosingTagToken {
		return s.consumeStart(tt, name, token.Attr)
	}
	if tt == xhtml.EndTagToken {
		s.consumeEnd(name, start)
	}
	return true
}

// consumeStart handles one opening or self-closing tag.
func (s *honeypotScan) consumeStart(tt xhtml.TokenType, name string, attrs []xhtml.Attribute) bool {
	if name == "plaintext" {
		return false
	}
	if name == "base" {
		if attrValue(attrs, "href") != "" {
			s.uncertain = true
		}
		return true
	}
	if s.enterStructural(name) {
		return true
	}
	if s.opaque() {
		return true
	}
	if name == "form" {
		s.openForm(tt, attrs)
		return true
	}
	if len(s.stack) > 0 {
		if hasHoneypotFormAttribute(attrs) {
			s.uncertain = true
		}
		s.observeControl(name, attrs)
		return true
	}
	if hasHoneypotFormAttribute(attrs) {
		s.uncertain = true
	}
	return true
}

// enterStructural tracks template, noscript, SVG and MathML nesting, where
// forms are not static page markup.
func (s *honeypotScan) enterStructural(name string) bool {
	switch name {
	case "template":
		s.templateDepth++
		return true
	case "noscript":
		s.noscriptDepth++
		return true
	case "svg", "math":
		s.foreignDepth++
		return true
	}
	return false
}

// leaveStructural closes a template, noscript, SVG or MathML nesting level.
func (s *honeypotScan) leaveStructural(name string) bool {
	switch name {
	case "template":
		if s.templateDepth > 0 {
			s.templateDepth--
			return true
		}
	case "noscript":
		if s.noscriptDepth > 0 {
			s.noscriptDepth--
			return true
		}
	case "svg", "math":
		if s.foreignDepth > 0 {
			s.foreignDepth--
			return true
		}
	}
	return false
}

// consumeEnd handles one closing tag.
func (s *honeypotScan) consumeEnd(name string, start int) {
	if s.leaveStructural(name) {
		return
	}
	if name != "form" || s.opaque() || len(s.stack) == 0 {
		return
	}
	top := s.stack[len(s.stack)-1]
	s.stack = s.stack[:len(s.stack)-1]
	if len(s.stack) > 0 {
		top.invalid = true
	}
	if top.invalid {
		return
	}
	top.closeOffset = start
	s.complete = append(s.complete, *top)
}

// openForm records one <form> start tag; a form inside another form is
// uncertain and marks both invalid.
func (s *honeypotScan) openForm(tt xhtml.TokenType, attrs []xhtml.Attribute) {
	form := &honeypotForm{action: attrValue(attrs, "action"), method: canonicalHoneypotMethod(attrValue(attrs, "method")), enctype: canonicalHoneypotEnctype(attrValue(attrs, "enctype")), names: map[string]bool{}, invalid: tt == xhtml.SelfClosingTagToken}
	if len(s.stack) > 0 {
		form.invalid = true
		for _, open := range s.stack {
			open.invalid = true
		}
	}
	s.stack = append(s.stack, form)
}

// observeControl folds a descendant form control into the open form's field
// names and sign-in/payment classification, and marks script-built or
// overridden forms invalid.
func (s *honeypotScan) observeControl(name string, attrs []xhtml.Attribute) {
	top := s.stack[len(s.stack)-1]
	if top.invalid {
		return
	}
	if disallowedHoneypotControl(name, attrs) {
		top.invalid = true
		return
	}
	if fieldName := attrValue(attrs, "name"); fieldName != "" && isHoneypotFormControl(name) {
		top.names[fieldName] = true
	}
	if isHoneypotFormControl(name) && sensitiveHoneypotControl(name, attrs) {
		top.sensitive = true
	}
}

// disallowedHoneypotControl reports whether a descendant control makes the
// form unsuitable: a form attribute referencing another form, a script, a
// submit override or a file upload that could exceed the bounded removal body.
func disallowedHoneypotControl(name string, attrs []xhtml.Attribute) bool {
	return hasHoneypotFormAttribute(attrs) || name == "script" || hasSubmitOverride(name, attrs) || isHoneypotFileInput(name, attrs)
}

// isHoneypotFileInput reports whether the control is a file upload.
func isHoneypotFileInput(name string, attrs []xhtml.Attribute) bool {
	return name == "input" && strings.EqualFold(strings.TrimSpace(attrValue(attrs, "type")), "file")
}

// hasHoneypotFormAttribute reports whether a control carries a form attribute
// that could associate it with a different form.
func hasHoneypotFormAttribute(attrs []xhtml.Attribute) bool {
	for _, attr := range attrs {
		if strings.EqualFold(attr.Key, "form") {
			return true
		}
	}
	return false
}

// hasSubmitOverride reports whether a submit control carries formaction or
// formmethod, which can redirect or change this form's submission.
func hasSubmitOverride(name string, attrs []xhtml.Attribute) bool {
	if name != "button" && name != "input" {
		return false
	}
	for _, attr := range attrs {
		key := strings.ToLower(attr.Key)
		if key == "formaction" || key == "formmethod" || key == "formenctype" {
			return true
		}
	}
	return false
}

// isHoneypotFormControl reports whether an element is a form field whose name
// could collide with the injected field.
func isHoneypotFormControl(name string) bool {
	switch name {
	case "input", "select", "textarea", "button", "output":
		return true
	}
	return false
}

// sensitiveHoneypotControl reports whether one form control marks a sign-in or
// payment form: a password input, a sensitive autocomplete token, or a
// sign-in/payment field name or id.
func sensitiveHoneypotControl(name string, attrs []xhtml.Attribute) bool {
	if name == "input" && strings.EqualFold(strings.TrimSpace(attrValue(attrs, "type")), "password") {
		return true
	}
	for _, token := range strings.Fields(strings.ToLower(attrValue(attrs, "autocomplete"))) {
		if honeypotSensitiveAutofill[token] {
			return true
		}
	}
	for _, key := range []string{"name", "id"} {
		if sensitiveHoneypotName(attrValue(attrs, key)) {
			return true
		}
	}
	return false
}

// sensitiveHoneypotName reports whether a field name or id matches a sign-in or
// payment marker after separators are removed.
func sensitiveHoneypotName(value string) bool {
	compact := strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(value))
	if compact == "" {
		return false
	}
	for _, part := range honeypotSensitiveNameParts {
		if strings.Contains(compact, part) {
			return true
		}
	}
	return false
}

// attrValue returns the first value of a lowercased attribute name.
func attrValue(attrs []xhtml.Attribute, name string) string {
	for _, attr := range attrs {
		if strings.EqualFold(attr.Key, name) {
			return attr.Val
		}
	}
	return ""
}

// canonicalHoneypotMethod lowercases a form method attribute.
func canonicalHoneypotMethod(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

// canonicalHoneypotEnctype lowercases and trims a form enctype attribute.
func canonicalHoneypotEnctype(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if cut := strings.IndexByte(value, ';'); cut >= 0 {
		value = strings.TrimSpace(value[:cut])
	}
	return value
}

// honeypotInsertionOffsets selects the closing-tag offsets of the eligible
// forms, in source order and bounded to maxHoneypotForms fields per page.
func honeypotInsertionOffsets(forms []honeypotForm, name, host, port string) []int {
	offsets := make([]int, 0, maxHoneypotForms)
	for _, form := range forms {
		if len(offsets) >= maxHoneypotForms {
			break
		}
		if honeypotFormEligible(form, name, host, port) {
			offsets = append(offsets, form.closeOffset)
		}
	}
	return offsets
}

// honeypotFormEligible reports whether one complete form may receive the hidden
// field: same-application POST, urlencoded or multipart, no sensitive fields,
// and no existing field with the installation's name.
func honeypotFormEligible(form honeypotForm, name, host, port string) bool {
	if form.invalid || form.sensitive || form.names[name] || form.method != "post" {
		return false
	}
	switch form.enctype {
	case "", "application/x-www-form-urlencoded", "multipart/form-data":
	default:
		return false
	}
	return sameApplicationFormAction(form.action, host, port)
}

// sameApplicationFormAction reports whether a form action targets this
// application: empty, relative, or an absolute http(s) URL on the same host
// and port. An absent port is the action scheme's default. Backslashes and
// control characters are refused because browsers treat them as URL syntax.
func sameApplicationFormAction(action, host, port string) bool {
	action = strings.TrimSpace(action)
	if action == "" {
		return true
	}
	if strings.ContainsAny(action, "\\\x00\r\n\t") {
		return false
	}
	parsed, e := url.Parse(action)
	if e != nil {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "" && scheme != "http" && scheme != "https" {
		return false
	}
	if parsed.Host == "" {
		return true
	}
	if !strings.EqualFold(parsed.Hostname(), host) {
		return false
	}
	return honeypotActionPort(parsed, port) == canonicalHoneypotPort(port)
}

// honeypotActionPort returns the canonical port a form action targets: its
// explicit port, the action scheme's default, or the request's own port when
// the action inherits the request scheme.
func honeypotActionPort(parsed *url.URL, requestPort string) string {
	if explicit := parsed.Port(); explicit != "" {
		return canonicalHoneypotPort(explicit)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	}
	return canonicalHoneypotPort(requestPort)
}

// canonicalHoneypotPort strips leading zeroes from a decimal port spelling.
func canonicalHoneypotPort(port string) string {
	port = strings.TrimLeft(strings.TrimSpace(port), "0")
	if port == "" {
		return "0"
	}
	return port
}

// honeypotFieldMarkup renders the injected field: hidden, aria-hidden,
// tabindex -1 and autocomplete off so browsers and password managers skip it,
// with no inline style or script.
func honeypotFieldMarkup(name string) []byte {
	return []byte(`<input type="text" name="` + html.EscapeString(name) + `" value="" autocomplete="off" tabindex="-1" aria-hidden="true" hidden>`)
}

// spliceHoneypotFields inserts markup at each closing-form offset, keeping
// every other byte of the page unchanged.
func spliceHoneypotFields(body []byte, offsets []int, markup []byte) []byte {
	out := make([]byte, 0, len(body)+len(markup)*len(offsets))
	last := 0
	for _, offset := range offsets {
		if offset < last || offset > len(body) {
			continue
		}
		out = append(out, body[last:offset]...)
		out = append(out, markup...)
		last = offset
	}
	return append(out, body[last:]...)
}
