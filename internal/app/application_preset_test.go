package app

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// WordPress block-editor saves always include block delimiter comments
// (<!-- wp:paragraph -->) which CRS 941180 matches. The application preset
// must let those saves through on the editor paths while the same markers stay
// detected everywhere else. Markup confirmation (#231), which accepts the
// markers in inert content on any path, is off so the test isolates the preset.
func TestApplicationPresetWordPressEditor(t *testing.T) {
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	runtime, options, e := compileManagedSignatures(set, managedSignatureOptions{SetID: set.ID, Mode: "block", BodyLimit: 1 << 20, MarkupConfirmation: "off", ApplicationPresets: []string{"wordpress"}})
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	a := &App{managedSlots: make(chan struct{}, 64)}
	blockContent := "<!-- wp:paragraph -->\n<p>Hello world</p>\n<!-- /wp:paragraph -->"
	jsonBody := func(values map[string]any) string {
		t.Helper()
		encoded, e := json.Marshal(values)
		if e != nil {
			t.Fatal(e)
		}
		return string(encoded)
	}
	save := func(name, method, path, contentType, body string, blocked bool) {
		t.Helper()
		r := httptest.NewRequestWithContext(context.Background(), method, "http://regression.test"+path, strings.NewReader(body))
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		r.Header.Set("User-Agent", "Regression client")
		_, got, _ := a.inspectManaged(runtime, options, r, netip.MustParseAddr("198.51.100.1"), true)
		if got != blocked {
			t.Fatalf("%s: blocked=%v want %v", name, got, blocked)
		}
		r.Body.Close()
	}
	// Block-editor REST save (issue repro) must pass under Baseline + preset.
	save("rest json save", "POST", "/wp-json/wp/v2/posts/1", "application/json",
		jsonBody(map[string]any{"title": "Hello", "content": blockContent, "status": "publish"}), false)
	// Classic/block-editor form save through post.php must pass.
	save("post.php form save", "POST", "/wp-admin/post.php", "application/x-www-form-urlencoded",
		"action=editpost&content="+strings.ReplaceAll(blockContent, " ", "+"), false)
	// The same markers in a non-editor path are still detected.
	save("non-editor path", "GET", "/search?q="+url.QueryEscape(blockContent), "", "", true)
	// The same markers in a non-content argument on the editor path are still detected.
	save("non-content argument", "POST", "/wp-json/wp/v2/posts/1", "application/json",
		jsonBody(map[string]any{"title": "Hello", "q": blockContent, "status": "publish"}), true)
	// The markers in the title of a non-editor request stay detected (title is
	// only exempt on the preset paths).
	save("title elsewhere", "POST", "/api/notes", "application/json",
		jsonBody(map[string]any{"title": blockContent}), true)
	// Without the preset the block-editor save is still blocked (the issue
	// repro on main).
	bare, bareOptions, e := compileManagedSignatures(set, managedSignatureOptions{SetID: set.ID, Mode: "block", BodyLimit: 1 << 20, MarkupConfirmation: "off"})
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := bare.WAF.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	r := httptest.NewRequestWithContext(context.Background(), "POST", "http://regression.test/wp-json/wp/v2/posts/1", strings.NewReader(jsonBody(map[string]any{"title": "Hello", "content": blockContent, "status": "publish"})))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "Regression client")
	if _, blocked, _ := a.inspectManaged(bare, bareOptions, r, netip.MustParseAddr("198.51.100.1"), true); !blocked {
		t.Fatal("block-editor save must stay blocked without the preset")
	}
	r.Body.Close()
}

// Preset ids are validated at policy save: unknown presets are rejected and
// the selection round-trips through normalize.
func TestApplicationPresetValidation(t *testing.T) {
	normalized, e := normalizeManagedSignatures(managedSignatureOptions{SetID: "set", Mode: "block", ApplicationPresets: []string{" WordPress ", "wordpress"}})
	if e != nil {
		t.Fatal(e)
	}
	if len(normalized.ApplicationPresets) != 1 || normalized.ApplicationPresets[0] != "wordpress" {
		t.Fatalf("presets not deduped: %v", normalized.ApplicationPresets)
	}
	if _, e = normalizeManagedSignatures(managedSignatureOptions{SetID: "set", Mode: "block", ApplicationPresets: []string{"drupal"}}); e == nil {
		t.Fatal("unknown preset accepted")
	}
	if _, e = normalizeManagedSignatures(managedSignatureOptions{SetID: "set", Mode: "block", ApplicationPresets: []string{"a", "b", "c", "d", "e"}}); e == nil {
		t.Fatal("preset count limit not enforced")
	}
}

// Stacked policies union their preset selections like scoped exclusions.
func TestApplicationPresetStacking(t *testing.T) {
	base := managedSignatureOptions{SetID: "set", Mode: "block", ApplicationPresets: []string{"wordpress"}}
	other := managedSignatureOptions{SetID: "set", Mode: "block", ApplicationPresets: []string{"wordpress"}}
	composed, e := composeManagedOptions([]scopeMember{{managed: base}, {managed: other}})
	if e != nil {
		t.Fatal(e)
	}
	if len(composed.ApplicationPresets) != 1 || composed.ApplicationPresets[0] != "wordpress" {
		t.Fatalf("stacked presets not deduped: %v", composed.ApplicationPresets)
	}
}

// The preset catalogue is served to the dashboard and agent surfaces, and the
// per-policy selection round-trips through the policy API with unknown
// preset ids rejected at save time.
func TestApplicationPresetPolicyRoundTrip(t *testing.T) {
	t.Parallel()
	api := exceptionsAPITest(t)
	var catalogue struct {
		Presets []applicationPreset `json:"presets"`
	}
	if e := json.Unmarshal(api.call("GET", "/api/application-presets", nil, 200), &catalogue); e != nil {
		t.Fatal(e)
	}
	if len(catalogue.Presets) == 0 || catalogue.Presets[0].ID != "wordpress" || len(catalogue.Presets[0].Exclusions) == 0 {
		t.Fatalf("catalogue not served: %+v", catalogue.Presets)
	}
	spec := func(presets any) map[string]any {
		return map[string]any{
			"spec": map[string]any{
				"name":                     "Preset policy",
				"mode":                     "observe",
				"requests_per_second":      100,
				"burst":                    200,
				"site_requests_per_second": 100,
				"site_burst":               200,
				"groups":                   []any{},
				"managed_signatures": map[string]any{
					"mode":                "off",
					"application_presets": presets,
				},
			},
			"applications": []any{},
		}
	}
	body := api.call("POST", "/api/policies", spec([]string{"drupal"}), 400)
	if !strings.Contains(string(body), "drupal") || !strings.Contains(string(body), "wordpress") {
		t.Fatalf("unknown preset rejection does not name preset and available list: %s", body)
	}
	id := mustID(t, api.call("POST", "/api/policies", spec([]string{" WordPress ", "wordpress"}), 200))
	var stored []policyView
	if e := json.Unmarshal(api.call("GET", "/api/policies", nil, 200), &stored); e != nil {
		t.Fatal(e)
	}
	for _, p := range stored {
		if p.ID != id {
			continue
		}
		saved := p.Spec.ManagedSignatures.ApplicationPresets
		if len(saved) != 1 || saved[0] != "wordpress" {
			t.Fatalf("application presets lost on round trip: %+v", saved)
		}
		return
	}
	t.Fatal("saved policy not found")
}
