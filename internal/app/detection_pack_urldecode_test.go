package app

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// Percent-encoded values in body placements the request parsers do not
// percent-decode — multipart parts, JSON strings and text bodies — reach the
// pack rules still encoded unless the rules transform. GoTestWAF's
// HTMLMultipartForm placement sends exactly this shape (its URL encoder runs
// url.PathEscape and the placeholder writes the result into a multipart
// field), which is how the two remaining #222 bypasses were measured. The
// payloads are this set's own family variants, not GoTestWAF text.
func TestDetectionPackEncodedPlacements(t *testing.T) {
	a, runtime, options := packRuntime(t)
	attacks := map[string]string{
		"yaml-python-new":   "!!python/object/new:subprocess.check_output [[\"id\"]]",
		"vbs-split-eval":    "Ev al (\"Ex\"&\"e\"&\"cute(\"\"x\"\")\")",
		"git-exec-backtick": "--exec=`id`--remote=origin",
	}
	benign := map[string]string{
		"yaml-prose": "We use YAML for configuration, see the Python docs.",
		"git-help":   "Use --exec to run a command after each commit in an interactive rebase.",
	}
	// placements maps a placement name to a request body builder that carries
	// the already percent-encoded value the way the client sends it.
	placements := map[string]func(t *testing.T, encoded string) (string, string){
		"multipart": func(t *testing.T, encoded string) (string, string) {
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
		"json": func(t *testing.T, encoded string) (string, string) {
			document, e := json.Marshal(map[string]string{"payload": encoded})
			if e != nil {
				t.Fatal(e)
			}
			return string(document), "application/json"
		},
		"text": func(_ *testing.T, encoded string) (string, string) {
			return "payload=" + encoded, "text/plain"
		},
	}
	inspect := func(t *testing.T, body, contentType string) []int {
		t.Helper()
		r := httptest.NewRequestWithContext(context.Background(), "POST", "http://heldout.test/submit", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		r.Header.Set("User-Agent", "Aegis-efficacy-heldout/1.0")
		r.Header.Set("Accept", "text/html")
		result, _, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("198.51.100.1"), true)
		var packIDs []int
		for _, id := range result.RuleIDs {
			if detectionPackBand(id) {
				packIDs = append(packIDs, id)
			}
		}
		return packIDs
	}
	for name, payload := range attacks {
		encoded := url.PathEscape(payload)
		for placement, build := range placements {
			body, contentType := build(t, encoded)
			if ids := inspect(t, body, contentType); len(ids) == 0 {
				t.Errorf("attack %s in %s: no pack rule matched the percent-encoded payload", name, placement)
			} else {
				t.Logf("attack %s in %s: pack rules %v", name, placement, ids)
			}
		}
	}
	for name, payload := range benign {
		encoded := url.PathEscape(payload)
		for placement, build := range placements {
			body, contentType := build(t, encoded)
			if ids := inspect(t, body, contentType); len(ids) != 0 {
				t.Errorf("benign %s in %s: percent-encoded look-alike matched pack rules %v", name, placement, ids)
			}
		}
	}
}
