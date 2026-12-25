package app

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// URL-encoded form values must all be inspected when parameter names differ
// only in letter case (GHSA-5jw3-qm44-qcxx). The old body processor replaced
// the entry of a case-insensitive map in random order, so one value could be
// lost from ARGS. Both orders are repeated because the old result was random.
func TestURLEncodedFormNamesDifferingByCaseAreInspected(t *testing.T) {
	t.Parallel()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	runtime, options, e := compileManagedSignatures(set, managedSignatureOptions{SetID: set.ID, Mode: "block", BodyLimit: 4096})
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	app := &App{managedSlots: make(chan struct{}, 64)}
	ip := netip.MustParseAddr("198.51.100.1")
	attacks := map[string]string{
		"sql":    "1 UNION SELECT username,password FROM users--",
		"script": "<script>alert(1)</script>",
		"shell":  "x; cat /etc/passwd",
	}
	for name, attack := range attacks {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, form := range []string{
				"field=" + url.QueryEscape(attack) + "&Field=ok",
				"Field=ok&field=" + url.QueryEscape(attack),
			} {
				for attempt := 0; attempt < 100; attempt++ {
					r := httptest.NewRequestWithContext(context.Background(), "POST", "http://regression.test/form", strings.NewReader(form))
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					r.Header.Set("User-Agent", "Regression client")
					if _, blocked, status := app.inspectManaged(runtime, options, r, ip); !blocked || status != 403 {
						r.Body.Close()
						t.Fatalf("attempt %d: blocked=%v status=%d form=%q", attempt, blocked, status, form)
					}
					r.Body.Close()
				}
			}
		})
	}
}
