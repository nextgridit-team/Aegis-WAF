package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Hidden link injection (issue #247, stage 1): an option in a policy's
// deception settings adds one invisible link to a per-installation trap path
// directly before the last </body> of complete UTF-8 text/html GET answers on
// the configured routes. The option is off by default; an absent block or one
// with an empty route list leaves every response byte and header untouched.
const (
	maxHiddenLinkRoutes = 16
	hiddenLinkPrefix    = "/_aegis/link/"
	hiddenLinkLimit     = 256 << 10
	hiddenLinkReadWait  = 5 * time.Second
)

// hiddenLinkRoute is one stored rule selecting pages that receive the link:
// the path pattern in its normalized spelling and the match mode.
type hiddenLinkRoute struct {
	PathPattern string `json:"path_pattern"`
	Match       string `json:"match,omitempty"`
}

// hiddenLinkRouteInput is the request twin of hiddenLinkRoute.
type hiddenLinkRouteInput struct {
	PathPattern string `json:"path_pattern"`
	Match       string `json:"match,omitempty"`
}

// hiddenLinkSettings is the stored hidden-link option.
type hiddenLinkSettings struct {
	Routes []hiddenLinkRoute `json:"routes,omitempty"`
}

// hiddenLinkSettingsInput is the request twin of hiddenLinkSettings.
type hiddenLinkSettingsInput struct {
	Routes []hiddenLinkRouteInput `json:"routes,omitempty"`
}

// compiledLinkRoute is one compiled hidden-link route.
type compiledLinkRoute struct {
	Pattern string
	Exact   bool
}

// compiledHiddenLink is the compiled hidden-link option; nil when off.
type compiledHiddenLink struct {
	Routes []compiledLinkRoute
}

// hiddenLinkKeys and hiddenLinkRouteKeys are the JSON keys the hidden_link
// option and its route entries accept.
var (
	hiddenLinkKeys      = map[string]bool{"routes": true}
	hiddenLinkRouteKeys = map[string]bool{"path_pattern": true, "match": true}
)

// hiddenLinkPlan carries the per-request decision to inject the link through
// the forwarding path. It is attached to the request context only when the
// selected policy enables hidden link injection and the request route matches.
type hiddenLinkPlan struct {
	href   string
	limit  int
	cancel context.CancelFunc
	timeUS *int64
}

type hiddenLinkContextKey struct{}

// rejectUnknownHiddenLinkKeys reports unknown keys in the deception.hidden_link
// object and its route entries by name, mirroring the trap-level guard.
// Malformed JSON is left to the strict decode step.
func rejectUnknownHiddenLinkKeys(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var settings map[string]json.RawMessage
	if e := json.Unmarshal(raw, &settings); e == nil {
		for _, key := range sortedKeys(settings) {
			if !hiddenLinkKeys[key] {
				return refused(fmt.Sprintf("deception hidden_link has unknown key %q; allowed keys are routes", key), refusalProblem{Code: codeUnknownField, Field: "spec.deception.hidden_link." + key, Allowed: []string{"routes"}, Hint: "remove the unknown hidden_link key"})
			}
		}
		var routes []map[string]json.RawMessage
		if e := json.Unmarshal(settings["routes"], &routes); e == nil {
			for n, route := range routes {
				for _, key := range sortedKeys(route) {
					if !hiddenLinkRouteKeys[key] {
						return refused(fmt.Sprintf("deception hidden_link route %d has unknown key %q; allowed keys are path_pattern and match", n+1, key), refusalProblem{Code: codeUnknownField, Field: fmt.Sprintf("spec.deception.hidden_link.routes[%d].%s", n, key), Allowed: []string{"path_pattern", "match"}, Hint: "remove the unknown hidden_link route key"})
					}
				}
			}
		}
	}
	return nil
}

// normalizeHiddenLinkRoute validates one hidden-link route and returns it with
// defaults materialized: the pattern in its normalized spelling and the match
// mode explicit. A prefix pattern of / is refused because it would select
// every page; an exact / selects only the root page and is allowed.
func normalizeHiddenLinkRoute(pattern, match string) (hiddenLinkRoute, error) {
	if match == "" {
		match = "prefix"
	}
	if match != "prefix" && match != "exact" {
		return hiddenLinkRoute{}, refused("deception hidden_link match must be prefix or exact", refusalProblem{Code: codeInvalidValue, Field: "spec.deception.hidden_link.routes.match", Received: match, Allowed: []string{"prefix", "exact"}, Hint: "set match to prefix or exact"})
	}
	if pattern == "" || len(pattern) > maxTrapPattern || !strings.HasPrefix(pattern, "/") || strings.ContainsRune(pattern, 0) {
		return hiddenLinkRoute{}, refused("deception hidden_link path_pattern must start with / and be at most 1024 bytes", refusalProblem{Code: codeInvalidValue, Field: "spec.deception.hidden_link.routes.path_pattern", Limit: maxLimit(maxTrapPattern, "bytes"), Hint: "start path_pattern with / and fit 1024 bytes"})
	}
	normalized := matchPath(pattern)
	if match == "prefix" && normalized == "/" {
		return hiddenLinkRoute{}, refused("deception hidden_link prefix must not match every path; there is no all-pages choice", refusalProblem{Code: codeInvalidValue, Field: "spec.deception.hidden_link.routes.path_pattern", Received: pattern, Hint: "use an exact path or a path prefix more specific than /"})
	}
	return hiddenLinkRoute{PathPattern: normalized, Match: match}, nil
}

// normalizeHiddenLink validates the optional hidden_link option. An absent
// block or an empty route list means off.
func normalizeHiddenLink(in *hiddenLinkSettingsInput) (*hiddenLinkSettings, error) {
	if in == nil || len(in.Routes) == 0 {
		return nil, nil
	}
	if len(in.Routes) > maxHiddenLinkRoutes {
		return nil, refused(fmt.Sprintf("at most %d deception hidden_link routes per policy", maxHiddenLinkRoutes), refusalProblem{Code: codeTooMany, Field: "spec.deception.hidden_link.routes", Received: len(in.Routes), Limit: maxLimit(maxHiddenLinkRoutes, "routes"), Hint: "keep at most the allowed number of hidden_link routes"})
	}
	routes := make([]hiddenLinkRoute, 0, len(in.Routes))
	for _, route := range in.Routes {
		normalized, e := normalizeHiddenLinkRoute(route.PathPattern, route.Match)
		if e != nil {
			return nil, e
		}
		routes = append(routes, normalized)
	}
	return &hiddenLinkSettings{Routes: routes}, nil
}

// compileHiddenLink validates the stored hidden_link option and compiles the
// route list. Absent or empty compiles to nil (off).
func compileHiddenLink(s *hiddenLinkSettings) (*compiledHiddenLink, error) {
	if s == nil || len(s.Routes) == 0 {
		return nil, nil
	}
	if len(s.Routes) > maxHiddenLinkRoutes {
		return nil, refused(fmt.Sprintf("at most %d deception hidden_link routes per policy", maxHiddenLinkRoutes), refusalProblem{Code: codeTooMany, Field: "spec.deception.hidden_link.routes", Received: len(s.Routes), Limit: maxLimit(maxHiddenLinkRoutes, "routes"), Hint: "keep at most the allowed number of hidden_link routes"})
	}
	routes := make([]compiledLinkRoute, 0, len(s.Routes))
	for _, route := range s.Routes {
		normalized, e := normalizeHiddenLinkRoute(route.PathPattern, route.Match)
		if e != nil {
			return nil, e
		}
		routes = append(routes, compiledLinkRoute{Pattern: normalized.PathPattern, Exact: normalized.Match == "exact"})
	}
	return &compiledHiddenLink{Routes: routes}, nil
}

// validateCachedHiddenLink re-checks the compiled hidden-link routes restored
// from the sealed snapshot cache: a corrupted cache must fail the restore
// instead of answering traffic with a forged route list.
func validateCachedHiddenLink(link *compiledHiddenLink) (*compiledHiddenLink, error) {
	if link == nil || len(link.Routes) == 0 {
		return nil, nil
	}
	if len(link.Routes) > maxHiddenLinkRoutes {
		return nil, refused("cached deception hidden_link is invalid", refusalProblem{Code: codePrecondition, Field: "spec.deception.hidden_link.routes", Hint: "re-save the policy deception settings"})
	}
	for _, route := range link.Routes {
		match := "prefix"
		if route.Exact {
			match = "exact"
		}
		normalized, e := normalizeHiddenLinkRoute(route.Pattern, match)
		if e != nil || normalized.PathPattern != route.Pattern {
			return nil, refused("cached deception hidden_link is invalid", refusalProblem{Code: codePrecondition, Field: "spec.deception.hidden_link.routes", Hint: "re-save the policy deception settings"})
		}
	}
	return link, nil
}

// composeHiddenLink unions the hidden-link routes of stacked scope members,
// keeping first-seen order and deduplicating identical routes under the
// per-policy route cap.
func composeHiddenLink(current, next *hiddenLinkSettings) (*hiddenLinkSettings, error) {
	if next == nil || len(next.Routes) == 0 {
		return current, nil
	}
	merged := hiddenLinkSettingsInput{}
	seen := map[hiddenLinkRoute]bool{}
	add := func(routes []hiddenLinkRoute) {
		for _, route := range routes {
			if !seen[route] {
				seen[route] = true
				merged.Routes = append(merged.Routes, hiddenLinkRouteInput(route))
			}
		}
	}
	if current != nil {
		add(current.Routes)
	}
	add(next.Routes)
	return normalizeHiddenLink(&merged)
}

// hiddenLinkPathFor derives this installation's trap path from the
// installation encryption key. Every installation has its own key, so the
// path differs per installation while staying stable across replicas and
// restarts that share the key.
func hiddenLinkPathFor(key []byte) string {
	mac := hmac.New(sha256.New, key)
	if _, e := mac.Write([]byte("aegis-hidden-link-v1")); e != nil {
		panic(e)
	}
	sum := mac.Sum(nil)
	return hiddenLinkPrefix + hex.EncodeToString(sum[:16])
}

// hiddenLinkPath returns the installation's hidden-link trap path.
func (a *App) hiddenLinkPath() string {
	return hiddenLinkPathFor(a.cfg.Key)
}

// matchesPath reports whether the request path selects one of the configured
// hidden-link routes, comparing normalized paths.
func (h *compiledHiddenLink) matchesPath(path string) bool {
	if h == nil {
		return false
	}
	path = matchPath(path)
	for _, route := range h.Routes {
		if route.Exact {
			if path == route.Pattern {
				return true
			}
			continue
		}
		if strings.HasPrefix(path, route.Pattern) {
			return true
		}
	}
	return false
}

// hiddenLinkPlan builds the per-request injection plan, or nil when the
// option is off, the policy does not apply, the client bypasses the WAF, the
// request is not a GET, the site streams, or the request path selects no
// route.
func (f *requestFlow) hiddenLinkPlan() *hiddenLinkPlan {
	if f.selected == nil || f.policy == nil || f.policy.hiddenLink == nil || f.network.BypassWAF || f.rt == nil {
		return nil
	}
	if f.r.Method != http.MethodGet || f.rt.site.TrafficProfile == "streaming" {
		return nil
	}
	if !f.policy.hiddenLink.matchesPath(f.path) {
		return nil
	}
	limit := f.selected.ManagedOptions.ResponseBodyLimit
	if limit <= 0 {
		limit = hiddenLinkLimit
	}
	return &hiddenLinkPlan{href: f.app.hiddenLinkPath(), limit: limit, timeUS: &f.hiddenLinkUS}
}

// linkPreviewAgentTokens are the user-agent markers of link-preview and
// prefetch agents that commonly follow links without a visitor behind them;
// they are allow-listed so a hidden-link visit from them never scores.
var linkPreviewAgentTokens = []string{
	"facebookexternalhit", "facebot", "twitterbot", "slackbot",
	"slack-imgproxy", "discordbot", "telegrambot", "whatsapp",
	"skypeuripreview", "linkedinbot", "pinterestbot", "redditbot",
	"embedly", "quora link preview", "vkshare", "w3c_validator",
	"google web preview", "google-pagespeed", "bingpreview", "outbrain",
	"nuzzel", "iframely",
}

// isLinkPreviewUserAgent reports whether a User-Agent names a link-preview or
// prefetch agent that should not be scored for following the hidden link.
func isLinkPreviewUserAgent(userAgent string) bool {
	if userAgent == "" {
		return false
	}
	lower := strings.ToLower(userAgent)
	for _, token := range linkPreviewAgentTokens {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

// hiddenLinkVisit reports whether the request asks for this installation's
// hidden-link trap path while the policy enables the option. Link-preview and
// prefetch agents are allow-listed and pass through like any other request.
func (f *requestFlow) hiddenLinkVisit() bool {
	if f.policy == nil || f.policy.hiddenLink == nil || f.app == nil || isLinkPreviewUserAgent(f.r.UserAgent()) {
		return false
	}
	return matchPath(f.path) == f.app.hiddenLinkPath()
}

// hiddenLinkMarkup renders the injected link with no inline script or style:
// hidden, aria-hidden, tabindex -1 and rel nofollow, so a strict content
// security policy keeps working and assistive technology skips it.
func hiddenLinkMarkup(href string) []byte {
	return []byte(`<a href="` + html.EscapeString(href) + `" hidden aria-hidden="true" tabindex="-1" rel="nofollow"></a>`)
}

// injectHiddenLink inserts the link directly before the last </body> outside
// scripts, comments and templates. When that place is not certain, or any
// error occurs, it reports false and the caller sends the original page.
func injectHiddenLink(body []byte, href string) (out []byte, ok bool) {
	defer func() {
		if recover() != nil {
			out, ok = nil, false
		}
	}()
	index := lastBodyCloseIndex(body)
	if index < 0 {
		return nil, false
	}
	link := hiddenLinkMarkup(href)
	out = make([]byte, 0, len(body)+len(link))
	out = append(out, body[:index]...)
	out = append(out, link...)
	out = append(out, body[index:]...)
	return out, true
}

// lastBodyCloseIndex finds the byte offset of the last </body> tag outside
// HTML comments, script/style/raw-text elements and templates. It returns -1
// when no such closing tag exists or the document's structure is uncertain
// (an unterminated comment, raw-text element or template).
func lastBodyCloseIndex(body []byte) int {
	index, last, templateDepth := 0, -1, 0
	for index < len(body) {
		offset := bytes.IndexByte(body[index:], '<')
		if offset < 0 {
			break
		}
		index += offset
		next, ok := scanHTMLConstruct(body, index, templateDepth, &last)
		if !ok {
			return -1
		}
		templateDepth = next.depth
		index = next.index
	}
	if templateDepth != 0 {
		return -1
	}
	return last
}

// htmlScanResult carries the scanner position and template nesting depth after
// one construct, plus whether the closing body tag candidate advanced.
type htmlScanResult struct {
	index int
	depth int
}

// scanHTMLConstruct consumes one comment, declaration, tag or raw-text element
// starting at the '<' at index, updating the last </body> candidate.
func scanHTMLConstruct(body []byte, index, templateDepth int, last *int) (htmlScanResult, bool) {
	if bytes.HasPrefix(body[index:], []byte("<!--")) {
		end := bytes.Index(body[index+4:], []byte("-->"))
		if end < 0 {
			return htmlScanResult{}, false
		}
		return htmlScanResult{index: index + 4 + end + 3, depth: templateDepth}, true
	}
	if index+1 < len(body) && (body[index+1] == '!' || body[index+1] == '?') {
		end := bytes.IndexByte(body[index:], '>')
		if end < 0 {
			return htmlScanResult{}, false
		}
		return htmlScanResult{index: index + end + 1, depth: templateDepth}, true
	}
	if index+1 < len(body) && body[index+1] == '/' {
		return scanClosingTag(body, index, templateDepth, last)
	}
	return scanOpeningTag(body, index, templateDepth)
}

// scanClosingTag consumes a closing tag; a </body> outside templates becomes
// the new candidate and a </template> closes one template nesting level.
func scanClosingTag(body []byte, index, templateDepth int, last *int) (htmlScanResult, bool) {
	name, ok := tagNameAt(body, index+2)
	if !ok {
		return htmlScanResult{index: index + 1, depth: templateDepth}, true
	}
	end, ok := tagEnd(body, index+2+len(name))
	if !ok {
		return htmlScanResult{}, false
	}
	lower := strings.ToLower(name)
	switch {
	case lower == "template" && templateDepth > 0:
		return htmlScanResult{index: end + 1, depth: templateDepth - 1}, true
	case lower == "body" && templateDepth == 0 && closingBodyBoundary(body, index+2+len(name)):
		*last = index
	}
	return htmlScanResult{index: end + 1, depth: templateDepth}, true
}

// scanOpeningTag consumes a start tag; raw-text elements (script, style and
// friends) are skipped through their closing tag, and template opens a nested
// template region whose content is ignored.
func scanOpeningTag(body []byte, index, templateDepth int) (htmlScanResult, bool) {
	name, ok := tagNameAt(body, index+1)
	if !ok {
		return htmlScanResult{index: index + 1, depth: templateDepth}, true
	}
	end, ok := tagEnd(body, index+1+len(name))
	if !ok {
		return htmlScanResult{}, false
	}
	lower := strings.ToLower(name)
	if lower == "plaintext" {
		// A <plaintext> start tag makes the rest of the document raw text: no
		// real </body> can follow, so the placement is never certain.
		return htmlScanResult{}, false
	}
	if lower == "template" {
		return htmlScanResult{index: end + 1, depth: templateDepth + 1}, true
	}
	if isRawTextElement(lower) {
		closeEnd, ok := skipRawTextElement(body, end+1, lower)
		if !ok {
			return htmlScanResult{}, false
		}
		return htmlScanResult{index: closeEnd, depth: templateDepth}, true
	}
	return htmlScanResult{index: end + 1, depth: templateDepth}, true
}

// closingBodyBoundary reports whether the bytes after a </body name are a
// valid end-tag boundary (whitespace or >), so </bodyguard> never matches.
func closingBodyBoundary(body []byte, pos int) bool {
	if pos >= len(body) {
		return false
	}
	return body[pos] == '>' || isHTMLSpace(body[pos])
}

// tagNameAt returns the tag name starting at pos when it begins with an ASCII
// letter; it stops at whitespace, '/', '>' or any other non-name byte.
func tagNameAt(body []byte, pos int) (string, bool) {
	if pos >= len(body) || !isASCIILetter(body[pos]) {
		return "", false
	}
	end := pos + 1
	for end < len(body) && isTagNameByte(body[end]) {
		end++
	}
	return string(body[pos:end]), true
}

// tagEnd scans from pos to the closing '>' of a tag, skipping quoted attribute
// values, and returns the '>' offset.
func tagEnd(body []byte, pos int) (int, bool) {
	var quote byte
	for pos < len(body) {
		c := body[pos]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			pos++
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '>':
			return pos, true
		}
		pos++
	}
	return 0, false
}

// skipRawTextElement skips raw text until the matching closing tag for name
// and returns the offset just past its '>'. It reports false when the element
// is never closed.
func skipRawTextElement(body []byte, pos int, name string) (int, bool) {
	for pos < len(body) {
		offset := bytes.IndexByte(body[pos:], '<')
		if offset < 0 {
			return 0, false
		}
		start := pos + offset
		if start+2 < len(body) && body[start+1] == '/' {
			closeName, ok := tagNameAt(body, start+2)
			if ok && strings.EqualFold(closeName, name) && closingBodyBoundary(body, start+2+len(closeName)) {
				end, ok := tagEnd(body, start+2+len(closeName))
				if !ok {
					return 0, false
				}
				return end + 1, true
			}
		}
		pos = start + 1
	}
	return 0, false
}

// isRawTextElement reports whether an element's content is raw text where a
// </body> string does not close the body.
func isRawTextElement(name string) bool {
	switch name {
	case "script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript":
		return true
	}
	return false
}

func isTagNameByte(c byte) bool {
	return isASCIILetter(c) || (c >= '0' && c <= '9') || c == '-' || c == ':'
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '	' || c == '\n' || c == '\r' || c == '\f'
}

// apply injects the link into an eligible response after response inspection.
// Any error, uncertainty or ineligible response leaves the original page
// bytes and headers untouched.
func (p *hiddenLinkPlan) apply(response *http.Response) {
	if !p.eligible(response) {
		return
	}
	started := time.Now()
	original, ok := p.readBody(response)
	if p.timeUS != nil {
		*p.timeUS += time.Since(started).Microseconds()
	}
	if !ok {
		return
	}
	updated, ok := injectHiddenLink(original, p.href)
	if !ok {
		response.Body = io.NopCloser(bytes.NewReader(original))
		return
	}
	response.Body = io.NopCloser(bytes.NewReader(updated))
	response.TransferEncoding = nil
	response.ContentLength = int64(len(updated))
	response.Header.Set("Content-Length", strconv.Itoa(len(updated)))
	weakenResponseETag(response.Header)
}

// eligible reports whether the response is a complete UTF-8 text/html 200 GET
// answer within the buffer limit that may be changed: not compressed, not a
// stream, not partial, not a download, not no-transform, not digest- or
// signature-protected.
func (p *hiddenLinkPlan) eligible(response *http.Response) bool {
	if response.Request == nil || response.Request.Method != http.MethodGet || response.StatusCode != http.StatusOK {
		return false
	}
	if response.Body == nil || response.Body == http.NoBody || response.ContentLength > int64(p.limit) {
		return false
	}
	return hiddenLinkHeadersEligible(response.Header)
}

// hiddenLinkHeadersEligible reports whether the response headers allow the
// page rewrite: not partial, not a download, not digest- or signature-
// protected, not no-transform, not compressed and text/html in UTF-8.
func hiddenLinkHeadersEligible(header http.Header) bool {
	if header.Get("Content-Range") != "" || header.Get("Content-Disposition") != "" {
		return false
	}
	if protectedResponseHeaders(header) || hasNoTransform(header.Values("Cache-Control")) || !identityResponseEncoding(header.Values("Content-Encoding")) {
		return false
	}
	return utf8HTMLContentType(header.Get("Content-Type"))
}

// utf8HTMLContentType reports whether a Content-Type is text/html in UTF-8
// (an absent charset is accepted when the body itself is valid UTF-8).
func utf8HTMLContentType(value string) bool {
	mediaType, params, e := mime.ParseMediaType(value)
	if e != nil || mediaType != "text/html" {
		return false
	}
	charset := strings.ToLower(strings.TrimSpace(params["charset"]))
	return charset == "" || charset == "utf-8" || charset == "utf8"
}

// protectedResponseHeaders reports whether the response carries a digest or
// signature over its bytes, in which case changing the page would make the
// header dishonest.
func protectedResponseHeaders(header http.Header) bool {
	for _, name := range []string{"Digest", "Content-Digest", "Repr-Digest", "Content-MD5", "Signature", "Signature-Input", "Content-Signature", "X-Signature"} {
		if len(header.Values(name)) > 0 {
			return true
		}
	}
	return false
}

// hasNoTransform reports whether a Cache-Control field list carries the
// no-transform directive.
func hasNoTransform(values []string) bool {
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			token := strings.TrimSpace(part)
			if cut := strings.IndexByte(token, '='); cut >= 0 {
				token = strings.TrimSpace(token[:cut])
			}
			if strings.EqualFold(token, "no-transform") {
				return true
			}
		}
	}
	return false
}

// identityResponseEncoding reports whether every Content-Encoding value names
// identity or is empty; compressed answers are never unpacked.
func identityResponseEncoding(values []string) bool {
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			encoding := strings.TrimSpace(part)
			if encoding != "" && !strings.EqualFold(encoding, "identity") {
				return false
			}
		}
	}
	return true
}

// readBody reads the complete response body within the configured limit. When
// the body exceeds the limit, fails or times out, it restores the original
// bytes for pass-through and reports false.
func (p *hiddenLinkPlan) readBody(response *http.Response) ([]byte, bool) {
	timer := time.AfterFunc(hiddenLinkReadWait, func() {
		if p.cancel != nil {
			p.cancel()
		}
	})
	prefix, readErr := io.ReadAll(io.LimitReader(response.Body, int64(p.limit)+1))
	stopped := timer.Stop()
	if readErr != nil || !stopped || len(prefix) > p.limit {
		response.Body = &replayResponseBody{prefix: bytes.NewReader(prefix), rest: response.Body}
		return nil, false
	}
	if e := response.Body.Close(); e != nil {
		slog.Debug("closing upstream response body", "error", e)
	}
	if !utf8.Valid(prefix) {
		response.Body = io.NopCloser(bytes.NewReader(prefix))
		return nil, false
	}
	return prefix, true
}

// replayResponseBody serves buffered bytes before delegating to the original
// body, preserving the upstream bytes when injection is skipped.
type replayResponseBody struct {
	prefix *bytes.Reader
	rest   io.ReadCloser
}

func (b *replayResponseBody) Read(p []byte) (int, error) {
	if b.prefix != nil {
		n, e := b.prefix.Read(p)
		if b.prefix.Len() == 0 {
			b.prefix = nil
		}
		if n > 0 || e != io.EOF {
			return n, e
		}
	}
	return b.rest.Read(p)
}

func (b *replayResponseBody) Close() error {
	return b.rest.Close()
}

// weakenResponseETag turns every strong ETag weak because the body changed;
// an already-weak ETag is left unchanged and conditional requests keep
// comparing the same validator.
func weakenResponseETag(header http.Header) {
	values := header.Values("ETag")
	if len(values) == 0 {
		return
	}
	header.Del("ETag")
	for _, value := range values {
		if value != "" && !strings.HasPrefix(value, "W/") {
			value = "W/" + value
		}
		header.Add("ETag", value)
	}
}
