package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func contentTypeRequest(method, path, contentType, body string) *http.Request {
	request := httptest.NewRequestWithContext(context.Background(), method, "http://managed.test"+path, strings.NewReader(body))
	request.Host = "managed.test"
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("User-Agent", "curl/8")
	request.Header.Set("Accept", "application/json")
	return request
}

// TestContentTypeProfiles pins the profile defaults: API and streaming sites
// accept NDJSON, octet-stream and CSP-report bodies without operator
// configuration; web sites keep the CRS default families, and every site
// accepts what browsers send on their own: CSP reports and text/plain (#286).
func TestContentTypeProfiles(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		writeTestString(t, w, `{"ok":true}`)
	}))
	defer up.Close()
	cases := map[string]map[string]int{
		"web": {
			"application/x-ndjson":              403,
			"application/octet-stream":          403,
			"application/csp-report":            200,
			"text/plain":                        200,
			"application/json":                  200,
			"application/vnd.api+json":          200,
			"application/xml":                   200,
			"application/soap+xml":              200,
			"application/x-www-form-urlencoded": 200,
		},
		"api": {
			"application/x-ndjson":       200,
			"application/octet-stream":   200,
			"application/csp-report":     200,
			"application/x-protobuf":     403,
			"application/msgpack":        403,
			"application/grpc-web+proto": 403,
			"text/plain":                 200,
			"application/x-evil":         403,
		},
		"streaming": {
			"application/x-ndjson":     200,
			"application/octet-stream": 200,
			"application/csp-report":   200,
		},
	}
	for profile, expectations := range cases {
		app := managedPublicFixture(t, up.URL)
		route := app.active.Load().routes["managed.test"]
		route.site.TrafficProfile = profile
		target, e := url.Parse(up.URL)
		if e != nil {
			t.Fatal(e)
		}
		route.proxy = newSiteProxy(target, route.site, HeaderSettings{}, nil)
		for contentType, expected := range expectations {
			body := map[string]string{
				"application/x-ndjson":              `{"id":1}` + "\n" + `{"id":2}` + "\n",
				"application/octet-stream":          "\xff\xfe\x00\x80\x28\xc3payload\x00",
				"application/csp-report":            `{"csp-report":{"document-uri":"https://app.example.com"}}`,
				"application/x-protobuf":            "\x0a\x03abc\x12\x04wxyz\xff",
				"application/msgpack":               "\x82\xa7compact\xc3\xa5super\x05",
				"application/grpc-web+proto":        "\x00\x00\x00\x00\x04\x0a\x02abc",
				"text/plain":                        "plain text body without markup",
				"application/x-evil":                "anything",
				"application/json":                  `{"name":"chair"}`,
				"application/vnd.api+json":          `{"data":[]}`,
				"application/xml":                   "<list><item>1</item></list>",
				"application/soap+xml":              "<env:Envelope/>",
				"application/x-www-form-urlencoded": "name=chair&count=2",
			}[contentType]
			request := contentTypeRequest("POST", "/api/items", contentType, body)
			recorder := httptest.NewRecorder()
			app.Public(recorder, request)
			if recorder.Code != expected {
				t.Errorf("%s %s got%d want%d", profile, contentType, recorder.Code, expected)
			}
			<-app.access
		}
	}
}

// TestContentTypeAllowlistOption pins the operator-facing option: configured
// types extend the built-in families, replace profile defaults, keep unknown
// types rejected and keep attack inspection on structured bodies.
func TestContentTypeAllowlistOption(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		writeTestString(t, w, `{"ok":true}`)
	}))
	defer up.Close()
	for _, profile := range []string{"web", "api"} {
		app := managedPublicFixture(t, up.URL, managedSignatureOptions{Mode: "block", AllowedContentTypes: []string{
			"application/x-protobuf", "application/msgpack", "application/grpc-web+proto", "text/plain", "application/graphql",
		}})
		route := app.active.Load().routes["managed.test"]
		route.site.TrafficProfile = profile
		target, e := url.Parse(up.URL)
		if e != nil {
			t.Fatal(e)
		}
		route.proxy = newSiteProxy(target, route.site, HeaderSettings{}, nil)
		accepted := map[string]string{
			"application/x-protobuf":     "\x0a\x03abc\x12\x04wxyz\xff",
			"application/msgpack":        "\x82\xa7compact\xc3\xa5super\x05",
			"application/grpc-web+proto": "\x00\x00\x00\x00\x04\x0a\x02abc",
			"text/plain":                 "plain text body without markup",
			"application/graphql":        "{ items { id } }",
			// built-in families stay accepted
			"application/json":                  `{"name":"chair"}`,
			"application/vnd.api+json":          `{"data":[]}`,
			"application/xml":                   "<list><item>1</item></list>",
			"application/x-www-form-urlencoded": "name=chair&count=2",
		}
		for contentType, body := range accepted {
			request := contentTypeRequest("POST", "/api/items", contentType, body)
			recorder := httptest.NewRecorder()
			app.Public(recorder, request)
			if recorder.Code != 200 {
				t.Errorf("%s %s got%d want200", profile, contentType, recorder.Code)
			}
			<-app.access
		}
		// unknown content types outside the allowlist stay rejected, with 920420 recorded
		request := contentTypeRequest("POST", "/api/items", "application/x-evil", "anything")
		recorder := httptest.NewRecorder()
		app.Public(recorder, request)
		if recorder.Code != 403 {
			t.Errorf("%s application/x-evil got%d want403", profile, recorder.Code)
		}
		event := <-app.access
		if !containsRuleID(event.managed.RuleIDs, 920420) {
			t.Errorf("%s application/x-evil missing rule 920420 in %v", profile, event.managed.RuleIDs)
		}
		// attack bodies in structured types stay blocked
		attack := contentTypeRequest("POST", "/api/items", "application/json", `{"query":"1' UNION SELECT password FROM users --"}`)
		attackRecorder := httptest.NewRecorder()
		app.Public(attackRecorder, attack)
		if attackRecorder.Code != 403 {
			t.Errorf("%s structured attack body got%d want403", profile, attackRecorder.Code)
		}
		<-app.access
		// an explicit list replaces the profile defaults
		if profile == "api" {
			defaultType := contentTypeRequest("POST", "/api/items", "application/csp-report", `{"csp-report":{}}`)
			defaultRecorder := httptest.NewRecorder()
			app.Public(defaultRecorder, defaultType)
			if defaultRecorder.Code != 403 {
				t.Errorf("explicit list did not replace profile defaults: got%d want403", defaultRecorder.Code)
			}
			<-app.access
		}
	}
}

// TestContentTypeRawBypass pins that declared types beyond the parsed
// families are not decoded into text arguments: the UTF-8, byte-range and
// header-injection rules must not fire on raw bytes.
func TestContentTypeRawBypass(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		writeTestString(t, w, `{"ok":true}`)
	}))
	defer up.Close()
	defaults := managedPublicFixture(t, up.URL)
	route := defaults.active.Load().routes["managed.test"]
	route.site.TrafficProfile = "api"
	target, e := url.Parse(up.URL)
	if e != nil {
		t.Fatal(e)
	}
	route.proxy = newSiteProxy(target, route.site, HeaderSettings{}, nil)
	explicit := managedPublicFixture(t, up.URL, managedSignatureOptions{Mode: "block", AllowedContentTypes: []string{"text/plain"}})
	explicit.active.Load().routes["managed.test"].site.TrafficProfile = "api"
	for _, payload := range []struct {
		app         *App
		contentType string
		body        string
		forbidden   []int
	}{
		{defaults, "application/octet-stream", "\xff\xfe\x00\x80\x28\xc3payload\x00", []int{920250, 920270}},
		{explicit, "text/plain; charset=utf-8", "plain text body without markup", nil},
		{defaults, "application/x-ndjson", `{"id":1}` + "\n" + `{"id":2}` + "\n", []int{921150}},
	} {
		request := contentTypeRequest("PUT", "/api/bulk", payload.contentType, payload.body)
		recorder := httptest.NewRecorder()
		payload.app.Public(recorder, request)
		if recorder.Code != 200 {
			t.Errorf("%s got%d want200", payload.contentType, recorder.Code)
		}
		event := <-payload.app.access
		for _, id := range payload.forbidden {
			if containsRuleID(event.managed.RuleIDs, id) {
				t.Errorf("%s fired %d on raw bytes: %v", payload.contentType, id, event.managed.RuleIDs)
			}
		}
	}
}

// TestContentTypeSimulation pins that simulate_rule_impact reproduces the
// content-type verdicts of the live path.
func TestContentTypeSimulation(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	app := managedPublicFixture(t, up.URL)
	app.active.Load().routes["managed.test"].site.TrafficProfile = "api"
	cases := []struct {
		contentType string
		expected    string
	}{
		{"application/x-ndjson", "allow"},
		{"application/octet-stream", "allow"},
		{"application/x-evil", "block"},
	}
	for _, c := range cases {
		out, _, e := simulatePayload(context.Background(), app, app.active.Load(), simulationPayload{
			Host: "managed.test", Method: "POST", Path: "/api/bulk", ClientIP: "198.51.100.2",
			Headers: map[string]string{"User-Agent": "curl/8", "Accept": "application/json", "Content-Type": c.contentType},
			Body:    `{"id":1}`,
		})
		if e != nil || out != c.expected {
			t.Errorf("%s simulation got %q want %q (%v)", c.contentType, out, c.expected, e)
		}
	}
}

func containsRuleID(ids []int, want int) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

func TestContentTypeNormalization(t *testing.T) {
	if o, e := normalizeManagedSignatures(managedSignatureOptions{AllowedContentTypes: []string{" Application/X-NDJSON ", "application/octet-stream", "application/x-ndjson"}}); e != nil || len(o.AllowedContentTypes) != 2 || o.AllowedContentTypes[0] != "application/octet-stream" {
		t.Fatal("content types not normalized", o.AllowedContentTypes, e)
	}
	invalid := [][]string{
		{"x-protobuf"},
		{"application/x-protobuf; charset=utf-8"},
		{"application/json script"},
		{""},
		{"application/x-protobuf script/type"},
		{"*/json"},
		{"application/*"},
	}
	for _, types := range invalid {
		if _, e := normalizeManagedSignatures(managedSignatureOptions{AllowedContentTypes: types}); e == nil {
			t.Fatal("invalid content types accepted", types)
		}
	}
	var many []string
	for i := 0; i < 17; i++ {
		many = append(many, "application/x-type"+string(rune('a'+i)))
	}
	if _, e := normalizeManagedSignatures(managedSignatureOptions{AllowedContentTypes: many}); e == nil {
		t.Fatal("more than 16 content types accepted")
	}
}
