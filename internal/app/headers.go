package app

import (
	"context"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"golang.org/x/net/http/httpguts"
)

// HSTSSettings configures the Strict-Transport-Security response header.
type HSTSSettings struct {
	Enabled           bool `json:"enabled"`
	MaxAgeSeconds     int  `json:"max_age_seconds"`
	IncludeSubdomains bool `json:"include_subdomains"`
}

// HeaderSettings configures HSTS and per-site request and response header changes.
type HeaderSettings struct {
	HSTS             *HSTSSettings     `json:"hsts,omitempty"`
	ForwardedHeaders string            `json:"forwarded_headers"`
	RequestSet       map[string]string `json:"request_set"`
	RequestRemove    []string          `json:"request_remove"`
	ResponseSet      map[string]string `json:"response_set"`
	ResponseRemove   []string          `json:"response_remove"`
}

var identityHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Real-Ip", "Cf-Connecting-Ip", "True-Client-Ip", "X-Client-Ip"}

func managedHeader(name string) bool {
	for _, h := range identityHeaders {
		if strings.EqualFold(h, name) {
			return true
		}
	}
	return false
}
func reservedHeader(name string) bool {
	switch strings.ToLower(name) {
	case "host", "connection", "proxy-connection", "keep-alive", "transfer-encoding", "content-length", "trailer", "te", "upgrade", "proxy-authenticate", "proxy-authorization":
		return true
	}
	return managedHeader(name) || strings.HasPrefix(strings.ToLower(name), "sec-websocket-")
}
func normalizeHeaders(s HeaderSettings) (HeaderSettings, error) {
	out := HeaderSettings{ForwardedHeaders: s.ForwardedHeaders, RequestSet: map[string]string{}, ResponseSet: map[string]string{}, RequestRemove: []string{}, ResponseRemove: []string{}}
	if s.HSTS != nil {
		if s.HSTS.MaxAgeSeconds < 0 || s.HSTS.MaxAgeSeconds > 63072000 {
			return out, refused("HSTS max age must be 0–63072000 seconds", refusalProblem{Code: codeOutOfRange, Field: "hsts.max_age_seconds", Received: s.HSTS.MaxAgeSeconds, Limit: rangeLimit(0, 63072000), Hint: "set hsts.max_age_seconds between 0 and 63072000"})
		}
		value := *s.HSTS
		out.HSTS = &value
	}
	if out.ForwardedHeaders == "" {
		out.ForwardedHeaders = "standard"
	}
	if out.ForwardedHeaders != "standard" && out.ForwardedHeaders != "off" {
		return out, refused("forwarded_headers must be standard or off", refusalProblem{Code: codeInvalidValue, Field: "forwarded_headers", Received: out.ForwardedHeaders, Allowed: []string{"standard", "off"}, Hint: "set forwarded_headers to standard or off"})
	}
	for _, side := range []struct {
		set       map[string]string
		remove    []string
		setOut    map[string]string
		removeOut *[]string
		prefix    string
	}{{s.RequestSet, s.RequestRemove, out.RequestSet, &out.RequestRemove, "request"}, {s.ResponseSet, s.ResponseRemove, out.ResponseSet, &out.ResponseRemove, "response"}} {
		if len(side.set)+len(side.remove) > 32 {
			return out, refused("at most 32 header operations per direction", refusalProblem{Code: codeTooMany, Field: side.prefix + "_set", Received: len(side.set) + len(side.remove), Limit: maxLimit(32, "operations"), Hint: "keep at most 32 set and remove operations per direction"})
		}
		seen := map[string]bool{}
		size := 0
		name := func(raw, field string) (string, error) {
			if raw != strings.TrimSpace(raw) || len(raw) > 128 || !httpguts.ValidHeaderFieldName(raw) {
				return "", refused("invalid header name", refusalProblem{Code: codeInvalidValue, Field: field, Received: raw, Limit: maxLimit(128, "bytes"), Hint: "use a valid HTTP header name of at most 128 bytes without surrounding spaces"})
			}
			n := http.CanonicalHeaderKey(raw)
			if reservedHeader(n) {
				return "", refused("forwarding and protocol headers are gateway-managed; use forwarding and Host settings", refusalProblem{Code: codeInvalidValue, Field: field, Received: n, Hint: "remove forwarding and protocol headers from header operations"})
			}
			if seen[n] {
				return "", refused("duplicate or conflicting header operations", refusalProblem{Code: codeDuplicate, Field: field, Received: n, Hint: "operate on each header name once per direction"})
			}
			seen[n] = true
			return n, nil
		}
		for raw, value := range side.set {
			n, e := name(raw, side.prefix+"_set")
			if e != nil {
				return out, e
			}
			if sensitiveKey(n) {
				return out, refused("static credential and cookie headers are not supported", refusalProblem{Code: codeInvalidValue, Field: side.prefix + "_set", Received: n, Hint: "remove credential and cookie headers from " + side.prefix + "_set"})
			}
			if len(value) > 4096 || !httpguts.ValidHeaderFieldValue(value) {
				return out, refused("header values must be valid HTTP values of at most 4096 bytes", refusalProblem{Code: codeInvalidValue, Field: side.prefix + "_set", Received: n, Limit: maxLimit(4096, "bytes"), Hint: "use a valid HTTP header value of at most 4096 bytes"})
			}
			size += len(n) + len(value)
			side.setOut[n] = value
		}
		for _, raw := range side.remove {
			n, e := name(raw, side.prefix+"_remove")
			if e != nil {
				return out, e
			}
			*side.removeOut = append(*side.removeOut, n)
		}
		if size > 32768 {
			return out, refused("custom headers exceed 32 KiB per direction", refusalProblem{Code: codeTooLarge, Field: side.prefix + "_set", Received: size, Limit: maxLimit(32768, "bytes"), Hint: "reduce the combined header names and values to at most 32 KiB per direction"})
		}
	}
	if out.HSTS != nil && out.HSTS.Enabled {
		if _, ok := out.ResponseSet["Strict-Transport-Security"]; ok {
			return out, refused("use the HSTS control instead of a conflicting response header", refusalProblem{Code: codeConflict, Field: "response_set", Received: "Strict-Transport-Security", Hint: "remove the Strict-Transport-Security entry and use hsts instead"})
		}
		for _, name := range out.ResponseRemove {
			if name == "Strict-Transport-Security" {
				return out, refused("use the HSTS control instead of a conflicting response header", refusalProblem{Code: codeConflict, Field: "response_remove", Received: "Strict-Transport-Security", Hint: "remove Strict-Transport-Security from response_remove and use hsts instead"})
			}
		}
	}
	return out, nil
}
func (s *HeaderSettings) applyResponse(h http.Header) {
	if s == nil {
		return
	}
	for _, name := range s.ResponseRemove {
		h.Del(name)
	}
	for name, value := range s.ResponseSet {
		h.Set(name, value)
	}
}

func (s *HeaderSettings) applyResponseSecurity(h http.Header, secure bool) {
	s.applyResponse(h)
	if s == nil || s.HSTS == nil || !s.HSTS.Enabled {
		return
	}
	// Replace any upstream value with this host's policy; emit only on verified
	// frontend TLS or a validated HTTPS indication from a configured proxy.
	h.Del("Strict-Transport-Security")
	if !secure {
		return
	}
	value := "max-age=" + strconv.Itoa(s.HSTS.MaxAgeSeconds)
	if s.HSTS.IncludeSubdomains {
		value += "; includeSubDomains"
	}
	h.Set("Strict-Transport-Security", value)
}

type proxyIdentityKey struct{}
type proxyIdentity struct {
	IP    netip.Addr
	Proto string
}

func forwardingIdentity(r *http.Request) proxyIdentity {
	if identity, ok := r.Context().Value(proxyIdentityKey{}).(proxyIdentity); ok {
		return identity
	}
	ip := netip.Addr{}
	if host, _, e := net.SplitHostPort(r.RemoteAddr); e == nil {
		if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
			ip = parsed
		}
	}
	// A malformed peer address leaves ip invalid, which keeps
	// X-Forwarded-For empty instead of forwarding an unverified value.
	proto := "http"
	if r.TLS != nil {
		proto = "https"
	}
	return proxyIdentity{ip.Unmap(), proto}
}
func rewriteProxyHeaders(pr *httputil.ProxyRequest, s HeaderSettings) {
	for _, name := range identityHeaders {
		pr.Out.Header.Del(name)
	}
	if s.ForwardedHeaders != "off" {
		identity := forwardingIdentity(pr.In)
		pr.SetXForwarded()
		if identity.IP.IsValid() {
			pr.Out.Header.Set("X-Forwarded-For", identity.IP.String())
			pr.Out.Header.Set("X-Real-IP", identity.IP.String())
		} else {
			pr.Out.Header.Del("X-Forwarded-For")
		}
		pr.Out.Header.Set("X-Forwarded-Proto", identity.Proto)
		_, port, e := net.SplitHostPort(pr.In.Host)
		if e != nil {
			port = "80"
			if identity.Proto == "https" {
				port = "443"
			}
		}
		pr.Out.Header.Set("X-Forwarded-Port", port)
	}
	for _, name := range s.RequestRemove {
		pr.Out.Header.Del(name)
	}
	for name, value := range s.RequestSet {
		pr.Out.Header.Set(name, value)
	}
}
func storeHeaderSettings(ctx context.Context, tx pgx.Tx, site int64, raw []byte) error {
	_, e := tx.Exec(ctx, "INSERT INTO proxy_headers(site_id,settings) VALUES($1,$2) ON CONFLICT(site_id) DO UPDATE SET settings=excluded.settings", site, raw)
	return e
}
