package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// Fixed identity header names and forwarding bounds. Values are personal
// data: they are encoded onto the upstream request only and never recorded in
// access logs, request samples or configuration exports.
const (
	identityHeaderSubject  = "X-Aegis-Identity-Subject"
	identityHeaderUser     = "X-Aegis-Identity-User"
	identityHeaderEmail    = "X-Aegis-Identity-Email"
	identityHeaderGroups   = "X-Aegis-Identity-Groups"
	identityHeaderPrefix   = "x-aegis-identity-"
	identityHeaderNameMax  = 128
	identityHeaderValueMax = 8192
	identityHeaderGroupMax = 100
	identityGroupValueMax  = 8192
)

var errIdentityHeaderLimit = errors.New("identity header value exceeds the forwarding limit")

type identityHeaderField struct {
	Enabled bool   `json:"enabled"`
	Header  string `json:"header,omitempty"`
}

type identityHeaderSettings struct {
	Enabled  bool                `json:"enabled"`
	Subject  identityHeaderField `json:"subject"`
	Username identityHeaderField `json:"username"`
	Email    identityHeaderField `json:"email"`
	Groups   identityHeaderField `json:"groups"`
}

func defaultIdentityHeaderSettings() identityHeaderSettings {
	return identityHeaderSettings{
		Subject:  identityHeaderField{Header: identityHeaderSubject},
		Username: identityHeaderField{Header: identityHeaderUser},
		Email:    identityHeaderField{Header: identityHeaderEmail},
		Groups:   identityHeaderField{Header: identityHeaderGroups},
	}
}

// normalizeIdentityHeaderDefaults fills the fixed default names for stored
// settings that predate this option or were written without explicit names.
func normalizeIdentityHeaderDefaults(s identityHeaderSettings) identityHeaderSettings {
	defaults := defaultIdentityHeaderSettings()
	fill := func(f *identityHeaderField, fallback string) {
		if f.Header == "" {
			f.Header = fallback
		}
	}
	fill(&s.Subject, defaults.Subject.Header)
	fill(&s.Username, defaults.Username.Header)
	fill(&s.Email, defaults.Email.Header)
	fill(&s.Groups, defaults.Groups.Header)
	return s
}

func normalizeIdentityHeaderSettings(s identityHeaderSettings) (identityHeaderSettings, error) {
	s = normalizeIdentityHeaderDefaults(s)
	fields := []struct {
		key      string
		field    *identityHeaderField
		fallback string
	}{
		{"subject", &s.Subject, identityHeaderSubject},
		{"username", &s.Username, identityHeaderUser},
		{"email", &s.Email, identityHeaderEmail},
		{"groups", &s.Groups, identityHeaderGroups},
	}
	used := map[string]string{}
	selected := 0
	for _, item := range fields {
		f := item.field
		if f.Header == "" {
			f.Header = item.fallback
		}
		name, e := validateIdentityHeaderName(f.Header, item.fallback, "identity_headers."+item.key)
		if e != nil {
			return s, e
		}
		f.Header = name
		normalized := normalizeIdentityHeaderName(name)
		if owner, ok := used[normalized]; ok {
			return s, refused("identity header names must be distinct", refusalProblem{Code: codeDuplicate, Field: "identity_headers." + item.key + ".header", Received: name, Hint: "choose a header name different from the one used by identity_headers." + owner})
		}
		used[normalized] = item.key
		if f.Enabled {
			selected++
		}
	}
	if s.Enabled && selected == 0 {
		return s, refused("enable at least one identity field to forward", refusalProblem{Code: codeMissingField, Field: "identity_headers", Hint: "enable subject, username, email or groups, or turn identity header forwarding off"})
	}
	return s, nil
}

func validateIdentityHeaderName(raw, ownDefault, fieldPath string) (string, error) {
	if raw != strings.TrimSpace(raw) || len(raw) > identityHeaderNameMax || !httpguts.ValidHeaderFieldName(raw) {
		return "", refused("invalid identity header name", refusalProblem{Code: codeInvalidValue, Field: fieldPath + ".header", Received: raw, Limit: maxLimit(identityHeaderNameMax, "bytes"), Hint: "use a valid HTTP header name of at most 128 bytes without surrounding spaces"})
	}
	name := http.CanonicalHeaderKey(raw)
	if identityHeaderForbidden(name) {
		return "", refused("identity header name is reserved by the gateway or a proxy", refusalProblem{Code: codeInvalidValue, Field: fieldPath + ".header", Received: name, Hint: "choose a header name that is not Host, Cookie, Authorization, Forwarded, X-Forwarded-*, a hop-by-hop header or another gateway-managed header"})
	}
	if strings.HasPrefix(normalizeIdentityHeaderName(name), identityHeaderPrefix) && !strings.EqualFold(name, ownDefault) {
		return "", refused("the X-Aegis-Identity-* namespace is reserved for Aegis", refusalProblem{Code: codeConflict, Field: fieldPath + ".header", Received: name, Hint: "use a different custom header name; X-Aegis-Identity-* names are managed by Aegis"})
	}
	return name, nil
}

func identityHeaderForbidden(name string) bool {
	normalized := normalizeIdentityHeaderName(name)
	if reservedHeader(normalized) {
		return true
	}
	switch normalized {
	case "cookie", "authorization", "set-cookie", "www-authenticate":
		return true
	}
	return false
}

// identityHeaderFieldSetting pairs one identity field with its setting key and
// fixed default header name.
type identityHeaderFieldSetting struct {
	key      string
	field    identityHeaderField
	fallback string
}

func identityHeaderFieldSettings(s identityHeaderSettings) []identityHeaderFieldSetting {
	defaults := defaultIdentityHeaderSettings()
	return []identityHeaderFieldSetting{
		{"subject", s.Subject, defaults.Subject.Header},
		{"username", s.Username, defaults.Username.Header},
		{"email", s.Email, defaults.Email.Header},
		{"groups", s.Groups, defaults.Groups.Header},
	}
}

// identityHeaderEffectiveName is the header name a field forwards under and
// the runtime strips from incoming requests, whether the field is selected for
// forwarding or not.
func identityHeaderEffectiveName(field identityHeaderField, fallback string) string {
	if field.Header == "" {
		return fallback
	}
	return field.Header
}

// validateIdentityHeaderConflicts rejects a configured identity header name
// that the application's request or response header operations also name,
// including names of fields the application does not forward.
func validateIdentityHeaderConflicts(s identityHeaderSettings, h HeaderSettings) error {
	used := headerSettingNames(h)
	for _, item := range identityHeaderFieldSettings(s) {
		name := identityHeaderEffectiveName(item.field, item.fallback)
		if side, ok := used[normalizeIdentityHeaderName(name)]; ok {
			problem := refusalProblem{Code: codeConflict, Field: "identity_headers." + item.key + ".header", Received: name, Hint: "remove " + name + " from headers." + side + " or choose another header name"}
			return refused(refusalDetailMessage("an identity header name is already used by another header setting", []refusalProblem{problem}), problem)
		}
	}
	return nil
}

// headerSettingNames maps every name used by the application's header
// operations to its setting side.
func headerSettingNames(h HeaderSettings) map[string]string {
	used := map[string]string{}
	for name := range h.RequestSet {
		used[normalizeIdentityHeaderName(name)] = "request_set"
	}
	for _, name := range h.RequestRemove {
		used[normalizeIdentityHeaderName(name)] = "request_remove"
	}
	for name := range h.ResponseSet {
		used[normalizeIdentityHeaderName(name)] = "response_set"
	}
	for _, name := range h.ResponseRemove {
		used[normalizeIdentityHeaderName(name)] = "response_remove"
	}
	return used
}

// validateIdentityHeaderSiteSettings rejects application header operations
// that would collide with a configured identity header name the runtime strips
// from requests, whether the field is selected for forwarding or not.
func validateIdentityHeaderSiteSettings(s identityHeaderSettings, h HeaderSettings) error {
	used := headerSettingNames(h)
	for _, item := range identityHeaderFieldSettings(s) {
		name := http.CanonicalHeaderKey(identityHeaderEffectiveName(item.field, item.fallback))
		if side, ok := used[normalizeIdentityHeaderName(name)]; ok {
			problem := refusalProblem{Code: codeConflict, Field: "headers." + side, Received: name, Hint: "remove " + name + " from headers." + side + " or change the application's identity header name"}
			return refused(refusalDetailMessage("a header operation conflicts with an identity header name", []refusalProblem{problem}), problem)
		}
	}
	return nil
}

// validateSiteIdentityHeaderConflicts reads the application's stored identity
// header settings and rejects header operations that name any configured
// identity header. The site save path and the configuration import both call
// it, so neither can store an operation the other refuses.
func validateSiteIdentityHeaderConflicts(ctx context.Context, q rowQuerier, siteID int64, h HeaderSettings) error {
	access, e := readApplicationAccess(ctx, q, siteID)
	if e != nil {
		return e
	}
	if e = validateIdentityHeaderSiteSettings(access.Settings.IdentityHeaders, h); e != nil {
		return e
	}
	return validateIdentityTokenSiteSettings(access.Settings.IdentityToken, h)
}

func normalizeIdentityHeaderName(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}

// identityHeaderNames lists the effective header names of every identity
// field — selected for forwarding or not — that must be stripped from
// incoming requests in every spelling, including the underscore variants
// proxies may map to the hyphen spelling.
func identityHeaderNames(s identityHeaderSettings) []string {
	fields := identityHeaderFieldSettings(s)
	out := make([]string, 0, len(fields))
	for _, item := range fields {
		name := identityHeaderEffectiveName(item.field, item.fallback)
		out = append(out, http.CanonicalHeaderKey(name))
	}
	return out
}

func identityHeaderMatches(name string, configured []string) bool {
	normalized := normalizeIdentityHeaderName(name)
	if strings.HasPrefix(normalized, identityHeaderPrefix) {
		return true
	}
	for _, want := range configured {
		if normalized == normalizeIdentityHeaderName(want) {
			return true
		}
	}
	return false
}

// stripIdentityHeaders removes every identity header from a request, its
// trailers and a synthetic Trailer declaration, matching all spellings and
// underscore variants.
func stripIdentityHeaders(r *http.Request, configured []string) {
	for key := range r.Header {
		if identityHeaderMatches(key, configured) {
			delete(r.Header, key)
		}
	}
	for key := range r.Trailer {
		if identityHeaderMatches(key, configured) {
			delete(r.Trailer, key)
		}
	}
	stripTrailerDeclaration(r.Header, configured)
	if r.Body != nil && r.Body != http.NoBody {
		if wrapper, ok := r.Body.(*identityTrailerBody); ok {
			wrapper.configured = configured
		} else {
			r.Body = &identityTrailerBody{ReadCloser: r.Body, request: r, configured: configured}
		}
	}
}

// identityTrailerBody strips identity trailers that arrive after the body was
// read, so an unannounced trailer value cannot survive in the request.
type identityTrailerBody struct {
	io.ReadCloser
	request    *http.Request
	configured []string
}

func (b *identityTrailerBody) clearTrailers() {
	for key := range b.request.Trailer {
		if identityHeaderMatches(key, b.configured) {
			delete(b.request.Trailer, key)
		}
	}
}

func (b *identityTrailerBody) Read(p []byte) (int, error) {
	n, e := b.ReadCloser.Read(p)
	if e != nil {
		b.clearTrailers()
	}
	return n, e
}

func (b *identityTrailerBody) Close() error {
	e := b.ReadCloser.Close()
	b.clearTrailers()
	return e
}

func stripTrailerDeclaration(h http.Header, configured []string) {
	keys := make([]string, 0, 2)
	for key := range h {
		if strings.EqualFold(key, "trailer") {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return
	}
	kept := []string{}
	for _, key := range keys {
		for _, line := range h[key] {
			for _, token := range strings.Split(line, ",") {
				name := strings.TrimSpace(token)
				if name == "" || identityHeaderMatches(name, configured) {
					continue
				}
				kept = append(kept, name)
			}
		}
		delete(h, key)
	}
	for _, name := range kept {
		h.Add("Trailer", name)
	}
}

func encodeIdentityHeaderValue(value string) string {
	return encodeIdentityValue(value, "")
}

func encodeIdentityGroupValue(value string) string {
	return encodeIdentityValue(value, ",")
}

func encodeIdentityValue(value, extraEscaped string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c >= 0x20 && c <= 0x7e && c != '%' && strings.IndexByte(extraEscaped, c) < 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0x0f])
	}
	return b.String()
}

// identityForwardHeaders builds the header values Aegis sets on a signed-in
// visitor's upstream request. An empty field is omitted. Reaching a limit
// fails the request instead of sending a shortened group list.
func identityForwardHeaders(identity applicationIdentity, settings identityHeaderSettings) (map[string]string, error) {
	if !settings.Enabled {
		return nil, nil
	}
	defaults := defaultIdentityHeaderSettings()
	out := map[string]string{}
	if e := addIdentityHeader(out, settings.Subject, defaults.Subject.Header, identity.Subject); e != nil {
		return nil, e
	}
	if e := addIdentityHeader(out, settings.Username, defaults.Username.Header, identity.Username); e != nil {
		return nil, e
	}
	if e := addIdentityHeader(out, settings.Email, defaults.Email.Header, identity.Email); e != nil {
		return nil, e
	}
	if !settings.Groups.Enabled {
		return out, nil
	}
	value, e := encodeIdentityGroups(identity.Groups)
	if e != nil {
		return nil, e
	}
	if value != "" {
		name := settings.Groups.Header
		if name == "" {
			name = defaults.Groups.Header
		}
		out[http.CanonicalHeaderKey(name)] = value
	}
	return out, nil
}

func addIdentityHeader(out map[string]string, field identityHeaderField, fallback, raw string) error {
	if !field.Enabled || raw == "" {
		return nil
	}
	value := encodeIdentityHeaderValue(raw)
	if len(value) > identityHeaderValueMax {
		return errIdentityHeaderLimit
	}
	name := field.Header
	if name == "" {
		name = fallback
	}
	out[http.CanonicalHeaderKey(name)] = value
	return nil
}

func encodeIdentityGroups(groups []string) (string, error) {
	if len(groups) > identityHeaderGroupMax {
		return "", errIdentityHeaderLimit
	}
	encoded := make([]string, 0, len(groups))
	for _, group := range groups {
		if group == "" {
			continue
		}
		encoded = append(encoded, encodeIdentityGroupValue(group))
	}
	value := strings.Join(encoded, ",")
	if len(value) > identityGroupValueMax {
		return "", errIdentityHeaderLimit
	}
	return value, nil
}

type applicationIdentityHeaderStateKey struct{}

type applicationIdentityHeaderState struct {
	Configured []string
	Outgoing   map[string]string
	// SignedIn records that the request passed the application access gate
	// with a valid session, so the access row can carry the
	// application_session signal the action report reads.
	SignedIn bool
}

func withApplicationIdentityHeaderState(ctx context.Context, state *applicationIdentityHeaderState) context.Context {
	return context.WithValue(ctx, applicationIdentityHeaderStateKey{}, state)
}

func applicationIdentityHeaderStateFrom(r *http.Request) applicationIdentityHeaderState {
	if state, ok := r.Context().Value(applicationIdentityHeaderStateKey{}).(*applicationIdentityHeaderState); ok && state != nil {
		return *state
	}
	return applicationIdentityHeaderState{}
}

func mutableApplicationIdentityHeaderState(r *http.Request) *applicationIdentityHeaderState {
	if state, ok := r.Context().Value(applicationIdentityHeaderStateKey{}).(*applicationIdentityHeaderState); ok && state != nil {
		return state
	}
	return &applicationIdentityHeaderState{}
}

// applyUpstreamIdentityHeaders sets the signed-in visitor's identity headers
// on the outbound request after every incoming identity header was stripped.
func applyUpstreamIdentityHeaders(h http.Header, state applicationIdentityHeaderState) {
	for name, value := range state.Outgoing {
		h.Set(name, value)
	}
}
