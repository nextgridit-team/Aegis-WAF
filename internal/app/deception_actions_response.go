package app

import (
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// selectedDeception returns the acting policy binding's deception block, or
// nil when the binding has none.
func (f *requestFlow) selectedDeception() *compiledDeceptionActions {
	if f.selected == nil {
		return nil
	}
	return f.selected.DeceptionActions
}

// deceptionResponse executes a deception action for the request: a sticky or
// newly triggered divert, a tarpit, or a decoy response. It runs inside
// rejectEnforced after the hard deny stages (network access, managed
// signatures, gateway protection), which always keep precedence, and before
// the plain rule block, which each deception action replaces. It reports
// whether the request was answered.
func (f *requestFlow) deceptionResponse() bool {
	if f.botEndpoint || f.selected == nil {
		return false
	}
	d := f.selectedDeception()
	if d == nil {
		return false
	}
	// Observe- and off-mode policies never execute deception: their rules
	// compile to observe, and a diversion left over from a block-mode
	// revision stops the moment the binding's mode changes.
	if f.selected.Protection == nil || f.selected.Protection.connectionMode != "block" {
		return false
	}
	key := divertKey{site: f.rt.site.ID, policy: f.selected.ID, client: f.clientIP}
	now := time.Now()
	if d.DivertTarget != nil && f.app.deception.diverted(key, now) {
		f.signals = append(f.signals, "deception_divert_active")
		f.forwardVia(f.r, d.Proxy, "divert")
		return true
	}
	return f.serveDeceptionAction(d, key, now)
}

// serveDeceptionAction executes the deception action the matched rules call
// for. It reports whether the request was answered.
func (f *requestFlow) serveDeceptionAction(d *compiledDeceptionActions, key divertKey, now time.Time) bool {
	switch f.deception {
	case deceptionDivert:
		return f.serveDivert(d, key, now)
	case deceptionTarpit:
		f.serveTarpit(d)
		return true
	case deceptionDecoy:
		f.serveDecoy(d)
		return true
	}
	return false
}

// serveDivert marks the client as diverted and proxies the request to the
// divert upstream. It reports whether the request was answered; a divert
// that lost its settings degrades to the plain block path instead.
func (f *requestFlow) serveDivert(d *compiledDeceptionActions, key divertKey, now time.Time) bool {
	if d.DivertTarget == nil || d.Settings.DivertSeconds < 1 {
		return false // degrade to the plain block path
	}
	f.app.deception.markDiverted(key, time.Duration(d.Settings.DivertSeconds)*time.Second, now)
	f.signals = append(f.signals, "deception_divert")
	f.forwardVia(f.r, d.Proxy, "divert")
	return true
}

// serveTarpit answers the request with a slowly dripping 200: it holds the
// connection open writing a small fixed chunk per drip interval until the
// configured duration elapses or the client goes away. Concurrency is capped
// by tarpitBegin; past the cap the request degrades to a plain block.
func (f *requestFlow) serveTarpit(d *compiledDeceptionActions) {
	release := f.app.deception.tarpitBegin(f.clientIP, d.Settings.TarpitMaxConcurrent, d.Settings.TarpitMaxPerClient)
	if release == nil {
		f.signals = append(f.signals, "deception_tarpit_capped")
		f.rec.Header().Set("Cache-Control", "no-store")
		f.rt.site.rejectRequest(f.rec, f.r, http.StatusForbidden, "policy_denied")
		return
	}
	defer release()
	f.signals = append(f.signals, "deception_tarpit")
	f.rec.responseSource = "tarpit"
	f.rec.Header().Set("Content-Type", "text/html; charset=utf-8")
	f.rec.Header().Set("Cache-Control", "no-store")
	f.rec.WriteHeader(http.StatusOK)
	controller := http.NewResponseController(f.rec)
	deadline := time.Now().Add(time.Duration(d.Settings.TarpitSeconds) * time.Second)
	drip := strings.Repeat(" ", tarpitDripBytes)
	for time.Now().Before(deadline) {
		select {
		case <-f.r.Context().Done():
			return
		case <-time.After(tarpitDripInterval):
		}
		if _, e := f.rec.Write([]byte(drip)); e != nil {
			return
		}
		if e := controller.Flush(); e != nil {
			return
		}
	}
}

// serveDecoy answers the request with a plausible but generated 200 for the
// probed path: the scanner maps fake ground instead of learning what is real
// from a 403. The body is a bounded deterministic template; the probed path
// is escaped and truncated before it is echoed.
func (f *requestFlow) serveDecoy(d *compiledDeceptionActions) {
	f.signals = append(f.signals, "deception_decoy")
	f.rec.responseSource = "decoy"
	body := decoyBody(f.r.URL.Path, d.Settings.DecoyBytes)
	f.rec.Header().Set("Content-Type", "text/html; charset=utf-8")
	f.rec.Header().Set("Cache-Control", "no-store")
	f.rec.Header().Set("Content-Length", strconv.Itoa(len(body)))
	f.rec.WriteHeader(http.StatusOK)
	if _, e := f.rec.Write(body); e != nil {
		return // the client went away mid-answer; nothing more to serve
	}
}

// decoyBody renders the decoy response for a probed path: a generic page that
// echoes the escaped path and offers plausible-looking links, bounded to the
// configured byte budget. Generation is a fixed template plus one escaped,
// truncated path, so the work is capped with the size.
func decoyBody(path string, limit int) []byte {
	echo := html.EscapeString(path)
	if len(echo) > decoyPathLimit {
		echo = echo[:decoyPathLimit]
	}
	var b strings.Builder
	b.Grow(decoyPathLimit + 256)
	b.WriteString("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>")
	b.WriteString(echo)
	b.WriteString("</title>\n</head>\n<body>\n<main>\n<h1>")
	b.WriteString(echo)
	b.WriteString("</h1>\n<p class=\"lead\">Welcome. This page is served from cache.</p>\n<ul>\n<li><a href=\"/\">Home</a></li>\n<li><a href=\"/about\">About</a></li>\n<li><a href=\"/contact\">Contact</a></li>\n<li><a href=\"/sitemap.xml\">Sitemap</a></li>\n</ul>\n</main>\n</body>\n</html>\n")
	body := []byte(b.String())
	if len(body) > limit {
		body = body[:limit]
	}
	return body
}
