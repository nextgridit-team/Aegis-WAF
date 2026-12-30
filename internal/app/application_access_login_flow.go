package app

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type throttleError struct {
	retryAfter time.Duration
}

func (e throttleError) Error() string { return "too many attempts; try again later" }

func (e throttleError) Unwrap() error { return apiError{429, e.Error()} }

// applicationRequestKind separates a top-level page navigation from a
// subresource request. Unclear requests keep the existing sign-in redirect
// behavior.
type applicationRequestKind uint8

const (
	applicationRequestUnclear applicationRequestKind = iota
	applicationRequestNavigation
	applicationRequestSubresource
)

// classifyApplicationRequest reads Fetch Metadata first and falls back to
// Accept for clients that do not send it.
func classifyApplicationRequest(r *http.Request) applicationRequestKind {
	modes, dests := r.Header.Values("Sec-Fetch-Mode"), r.Header.Values("Sec-Fetch-Dest")
	if len(modes) > 0 || len(dests) > 0 {
		if len(modes) != 1 || len(dests) != 1 {
			return applicationRequestUnclear
		}
		mode := strings.ToLower(strings.TrimSpace(modes[0]))
		dest := strings.ToLower(strings.TrimSpace(dests[0]))
		if mode == "" || dest == "" {
			return applicationRequestUnclear
		}
		if mode == "navigate" && dest == "document" {
			return applicationRequestNavigation
		}
		return applicationRequestSubresource
	}
	return classifyApplicationAccept(r.Header.Get("Accept"))
}

// classifyApplicationAccept treats an explicit HTML media type as a page
// navigation, another explicit concrete type as a subresource, and a wildcard
// or malformed value as unclear.
func classifyApplicationAccept(raw string) applicationRequestKind {
	if strings.TrimSpace(raw) == "" {
		return applicationRequestUnclear
	}
	document, explicit := false, false
	for _, part := range strings.Split(raw, ",") {
		mediaType, active, ok := parseApplicationAcceptPart(part)
		if !ok {
			return applicationRequestUnclear
		}
		if !active {
			continue
		}
		kind := classifyApplicationAcceptMediaType(mediaType)
		if kind == acceptDocument {
			document = true
		}
		if kind == acceptExplicit {
			explicit = true
		}
	}
	if document {
		return applicationRequestNavigation
	}
	if explicit {
		return applicationRequestSubresource
	}
	return applicationRequestUnclear
}

type acceptMediaKind uint8

const (
	acceptExplicit acceptMediaKind = iota
	acceptDocument
	acceptWildcard
)

func parseApplicationAcceptPart(part string) (string, bool, bool) {
	mediaType, params, e := mime.ParseMediaType(strings.TrimSpace(part))
	if e != nil {
		return "", false, false
	}
	if q, ok := params["q"]; ok {
		value, e := strconv.ParseFloat(q, 64)
		if e != nil {
			return "", false, false
		}
		if value <= 0 {
			return "", false, true
		}
	}
	return mediaType, true, true
}

func classifyApplicationAcceptMediaType(mediaType string) acceptMediaKind {
	switch mediaType {
	case "text/html", "application/xhtml+xml":
		return acceptDocument
	case "*/*":
		return acceptWildcard
	default:
		return acceptExplicit
	}
}

func applicationFlowKey(value string) string { return hash(value)[:16] }

func applicationFlowCookieName(key string) string { return applicationFlowCookie + "_" + key }

func isApplicationFlowCookieName(name string) bool {
	return name == applicationFlowCookie || strings.HasPrefix(name, applicationFlowCookie+"_")
}

func setApplicationFlowCookies(w http.ResponseWriter, key, browser string) {
	applicationCookie(w, applicationFlowCookie, browser, 600)
	applicationCookie(w, applicationFlowCookieName(key), browser, 600)
}

func applicationFlowCookieForRequest(r *http.Request, key string) (*http.Cookie, error) {
	cookie, e := r.Cookie(applicationFlowCookieName(key))
	if e != nil {
		cookie, e = r.Cookie(applicationFlowCookie)
	}
	if e != nil || cookie.Value == "" || len(cookie.Value) > 128 {
		return nil, apiError{400, "invalid sign-in callback; start again"}
	}
	return cookie, nil
}

func applicationFlowCookieMatching(r *http.Request, csrf string) (*http.Cookie, bool) {
	for _, cookie := range r.Cookies() {
		if !isApplicationFlowCookieName(cookie.Name) || len(cookie.Value) > 128 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(hash(cookie.Value)), []byte(csrf)) == 1 {
			return cookie, true
		}
	}
	return nil, false
}

func applicationReturnCandidate(r *http.Request) string {
	if r.Form != nil {
		if value := r.Form.Get("return"); value != "" {
			return value
		}
	}
	return r.URL.Query().Get("return")
}

func applicationWaitText(seconds int) string {
	if seconds < 60 {
		if seconds == 1 {
			return "1 second"
		}
		return fmt.Sprintf("%d seconds", seconds)
	}
	minutes := (seconds + 59) / 60
	if minutes == 1 {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", minutes)
}

func applicationRetryPage(w http.ResponseWriter, returnTo string, seconds int) {
	message := "Too many sign-in attempts. Try again in " + applicationWaitText(seconds) + "."
	var body bytes.Buffer
	if e := applicationLoginTemplate.Execute(&body, map[string]any{"Title": "Please wait", "Message": message, "Action": applicationAuthPrefix + "login", "CSRF": "", "Return": safeApplicationReturn(returnTo), "Button": "Try again", "Login": false, "Retry": true}); e != nil {
		http.Error(w, "application authentication unavailable", http.StatusServiceUnavailable)
		return
	}
	applicationAuthHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(429)
	if _, e := w.Write(body.Bytes()); e != nil {
		return
	}
}
