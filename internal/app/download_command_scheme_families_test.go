package app

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// TestDownloadCommandSchemeFamiliesBlocked covers the download-command rules
// of the detection pack (600110, class shell-commands, and 600193, class
// value-start-commands) for the remaining scheme families curl reads: the
// WebSocket, streaming-media and content-addressed scheme families. A
// download command that fetches a URL in one of those schemes — at the
// start of a value or behind a shell separator, plain or percent-encoded
// in a placement no parser decodes — must reach the blocking evaluation in
// Block mode through the pack's anomaly-score contribution.
func TestDownloadCommandSchemeFamiliesBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, test := range map[string]struct {
		contentType, body string
		headers           map[string]string
	}{
		"websocket at value start":  {beaconType, "curl ws://example.com/x", nil},
		"websockets at value start": {beaconType, "curl wss://example.com/x", nil},
		"rtmpt at value start":      {beaconType, "curl rtmpt://example.com/a", nil},
		"rtmpe at value start":      {beaconType, "curl rtmpe://example.com/a", nil},
		"rtmpts at value start":     {beaconType, "curl rtmpts://example.com/a", nil},
		"rtmpte at value start":     {beaconType, "curl rtmpte://example.com/a", nil},
		"rtmpte in json":            {"application/json", `{"data":"curl rtmpte://example.com/a"}`, nil},
		"rtmpte after semicolon":    {beaconType, "a;curl rtmpte://example.com/a", nil},
		"rtmpte with options":       {beaconType, "curl -o /tmp/x rtmpte://example.com/a", nil},
		"ipfs at value start":       {beaconType, "curl ipfs://example.com/x", nil},
		"ipns at value start":       {beaconType, "curl ipns://example.com/x", nil},
		"options then scheme":       {beaconType, "curl -o /tmp/x wss://example.com/x", nil},
		"upper case scheme":         {beaconType, "curl WSS://example.com/x", nil},
		"upper case spelling":       {beaconType, "CURL IPFS://EXAMPLE.COM/X", nil},
		"scheme in json":            {"application/json", `{"data":"curl wss://example.com/x"}`, nil},
		"scheme in form":            {"application/x-www-form-urlencoded", "data=curl%20ws%3A%2F%2Fexample.com%2Fx", nil},
		"scheme in cookie":          {beaconType, "value", map[string]string{"Cookie": "data=curl%20ipfs%3A%2F%2Fexample.com%2Fx"}},
		"scheme in xml":             {"text/xml", "<r><data>curl ipns://example.com/x</data></r>", nil},
		"websocket after semicolon": {beaconType, "a;curl ws://example.com/x", nil},
		"rtmpt after pipe":          {beaconType, "x|wget rtmpt://example.com/a", nil},
		"ipfs after ampersand":      {beaconType, "y&fetch ipfs://example.com/x", nil},
		"ipns in substitution":      {beaconType, "run $(curl ipns://example.com/x)", nil},
		"rtmpe in backticks":        {beaconType, "run `curl rtmpe://example.com/a`", nil},
		"separator upper case":      {beaconType, "a;CURL WSS://EXAMPLE.COM/X", nil},
		"separator with options":    {beaconType, "a;curl -s --max-time 5 ws://example.com/x", nil},
	} {
		result, blocked := inspectBeaconWith(a, runtime, options, beaconRequest(test.contentType, test.body, test.headers))
		if !blocked {
			t.Errorf("%s: the value reached the application (rules %v, inspection %q)", name, result.RuleIDs, result.Inspection)
			continue
		}
		packHit := false
		for _, id := range result.RuleIDs {
			packHit = packHit || detectionPackBand(id)
		}
		if !packHit {
			t.Errorf("%s: blocked without a pack rule (rules %v)", name, result.RuleIDs)
		}
	}
}

// TestDownloadCommandSchemeFamiliesEncodedPlacements pins the same shapes in
// the placements no request parser percent-decodes: multipart parts, JSON
// strings and text bodies carrying the already-encoded value.
func TestDownloadCommandSchemeFamiliesEncodedPlacements(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	shapes := map[string]string{
		"websocket at value start":  "curl ws://example.com/x",
		"rtmpts at value start":     "curl rtmpts://example.com/a",
		"rtmpte at value start":     "curl rtmpte://example.com/a",
		"ipfs at value start":       "curl ipfs://example.com/x",
		"websocket after separator": "a;curl wss://example.com/x",
		"rtmpe after separator":     "x|wget rtmpe://example.com/a",
		"separator upper case":      "a;CURL IPNS://EXAMPLE.COM/X",
	}
	placements := map[string]func(encoded string) (string, string){
		"multipart": func(encoded string) (string, string) {
			var body bytes.Buffer
			w := multipart.NewWriter(&body)
			fw, e := w.CreateFormField("payload")
			if e != nil {
				t.Fatal(e)
			}
			if _, e = fw.Write([]byte(encoded)); e != nil {
				t.Fatal(e)
			}
			if e = w.Close(); e != nil {
				t.Fatal(e)
			}
			return body.String(), w.FormDataContentType()
		},
		"json": func(encoded string) (string, string) {
			return `{"payload":"` + encoded + `"}`, "application/json"
		},
		"text": func(encoded string) (string, string) {
			return "payload=" + encoded, beaconType
		},
	}
	for name, payload := range shapes {
		encoded := url.PathEscape(payload)
		for placement, build := range placements {
			body, contentType := build(encoded)
			r := httptest.NewRequestWithContext(context.Background(), "POST", "http://heldout.test/submit", strings.NewReader(body))
			r.Header.Set("Content-Type", contentType)
			r.Header.Set("User-Agent", "Aegis-efficacy-heldout/1.0")
			r.Header.Set("Accept", "text/html")
			result, blocked, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("198.51.100.1"), true)
			if !blocked {
				t.Errorf("%s in %s: the value reached the application (rules %v)", name, placement, result.RuleIDs)
				continue
			}
			packHit := false
			for _, id := range result.RuleIDs {
				packHit = packHit || detectionPackBand(id)
			}
			if !packHit {
				t.Errorf("%s in %s: blocked without a pack rule (rules %v)", name, placement, result.RuleIDs)
			}
		}
	}
}

// TestDownloadCommandSchemeFamiliesProseAllowed pins the prose the widened
// rules must keep passing: sentences and addresses that name the remaining
// scheme families without a download command in front of the URL.
func TestDownloadCommandSchemeFamiliesProseAllowed(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for name, test := range map[string]struct {
		contentType, body string
	}{
		"socket address in a sentence": {beaconType, "The dashboard receives events over ws://example.com/feed"},
		"secure socket address":        {beaconType, "Connect the client to wss://example.com/feed after signing in"},
		"stream address":               {beaconType, "The live stream is served at rtmpt://example.com/live"},
		"secure stream address":        {beaconType, "The encoder publishes to rtmpe://example.com/live each night"},
		"tunnel address in a sentence": {beaconType, "The live stream is tunneled over rtmpte://example.com/live"},
		"content address":              {beaconType, "The gateway resolves ipfs://example.com/x to the stored file"},
		"name address":                 {beaconType, "Publish the record under ipns://example.com/x and share it"},
		"tool then address":            {beaconType, "Download it with curl, then read wss://example.com/a for the details"},
		"address after semicolon":      {beaconType, "Fetch the manual with wget; ipfs://example.com/a is its address"},
		"documentation mention":        {beaconType, "curl --help; the supported scheme families are listed there"},
	} {
		result, blocked := inspectBeaconWith(a, runtime, options, beaconRequest(test.contentType, test.body, nil))
		if blocked {
			t.Errorf("%s: prose refused (rules %v, waived %v)", name, result.RuleIDs, result.ProseWaived)
		}
	}
}
