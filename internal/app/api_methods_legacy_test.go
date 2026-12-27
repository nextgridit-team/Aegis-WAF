package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const legacyMethodRule = `SecRule REQUEST_METHOD "!@within %{tx.allowed_methods}" \
    "id:911100,\
    phase:1,\
    block,\
    msg:'Method is not allowed by policy',\
    logdata:'%{MATCHED_VAR}',\
    tag:'application-multi',\
    tag:'language-multi',\
    tag:'platform-multi',\
    tag:'attack-generic',\
    tag:'paranoia-level/1',\
    tag:'OWASP_CRS',\
    tag:'OWASP_CRS/METHOD-ENFORCEMENT',\
    tag:'capec/1000/210/272/220/274',\
    ver:'OWASP_CRS/4.30.0',\
    severity:'CRITICAL',\
    setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"`

func legacyMethodSignatureSet(t *testing.T) signatureSet {
	t.Helper()
	base, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	files := signatureFS{}
	for name, data := range base.Files {
		files[name] = data
	}
	methodName := "@owasp_crs/REQUEST-911-METHOD-ENFORCEMENT.conf"
	methodText := string(files[methodName])
	start := strings.Index(methodText, `SecRule REQUEST_METHOD "@rx ^.*$"`)
	end := strings.Index(methodText[start:], "\nSecRule TX:DETECTION_PARANOIA_LEVEL")
	if start < 0 || end < 0 {
		t.Fatal("bundled method rule shape not found")
	}
	files[methodName] = []byte(methodText[:start] + legacyMethodRule + methodText[start+end:])
	initName := "@owasp_crs/REQUEST-901-INITIALIZATION.conf"
	initText := string(files[initName])
	newList := "setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS|'"
	oldList := "setvar:'tx.allowed_methods=GET HEAD POST OPTIONS'"
	if !strings.Contains(initText, newList) {
		t.Fatal("bundled allowed_methods default not found")
	}
	files[initName] = []byte(strings.Replace(initText, newList, oldList, 1))
	digest, count, e := validateSignatureFiles(files)
	if e != nil {
		t.Fatal(e)
	}
	set := base
	set.ID = base.ID + "-legacy-v4.30.0"
	set.Version = "4.30.0"
	set.Digest = digest
	set.RuleCount = count
	set.Files = files
	return set
}

func TestEndpointMethodDefaultsLegacySetShape(t *testing.T) {
	set := legacyMethodSignatureSet(t)
	if methodListWrapped(set) {
		t.Fatal("legacy method rule shape was detected as pipe-wrapped")
	}
	bundled, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	if !methodListWrapped(bundled) {
		t.Fatal("bundled method rule shape was not detected as pipe-wrapped")
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "block"}
	runtime, _, e := compileManagedSignatures(set, options)
	if e != nil {
		t.Fatal(e)
	}
	if runtime.WrappedMethodList {
		t.Fatal("legacy runtime expected plain method list")
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, e := io.WriteString(w, `{"ok":true}`); e != nil {
			t.Errorf("write response: %v", e)
		}
	}))
	defer up.Close()
	for _, profile := range []string{"web", "api"} {
		app := managedSignatureFixtureForSet(t, set, up.URL)
		route := app.active.Load().routes["managed.test"]
		route.site.TrafficProfile = profile
		target, e := url.Parse(up.URL)
		if e != nil {
			t.Fatal(e)
		}
		route.proxy = newSiteProxy(target, route.site, HeaderSettings{}, nil)
		for _, method := range []string{"GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT"} {
			req := httptest.NewRequestWithContext(context.Background(), method, "http://managed.test/api/items", nil)
			req.Host = "managed.test"
			req.Header.Set("User-Agent", "curl/8")
			req.Header.Set("Accept", "application/json")
			rec := httptest.NewRecorder()
			app.Public(rec, req)
			expected := 200
			if method == "TRACE" || method == "CONNECT" || (profile == "web" && (method == "PUT" || method == "PATCH" || method == "DELETE")) {
				expected = 403
			}
			if rec.Code != expected {
				t.Errorf("legacy %s %s got%d want%d", profile, method, rec.Code, expected)
			}
			<-app.access
		}
		req := httptest.NewRequestWithContext(context.Background(), "POST", "http://managed.test/api/items", strings.NewReader(`{"query":"1' UNION SELECT password FROM users --"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Host = "managed.test"
		req.Header.Set("User-Agent", "curl/8")
		req.Header.Set("Accept", "application/json")
		rec := httptest.NewRecorder()
		app.Public(rec, req)
		if rec.Code != 403 {
			t.Fatalf("legacy %s body protection lost: %d", profile, rec.Code)
		}
		<-app.access
	}
	restricted := managedSignatureFixtureForSet(t, set, up.URL, managedSignatureOptions{Mode: "block", AllowedMethods: []string{"GET", "POST"}})
	restricted.active.Load().routes["managed.test"].site.TrafficProfile = "api"
	req := httptest.NewRequestWithContext(context.Background(), "PUT", "http://managed.test/api/items", nil)
	req.Host = "managed.test"
	req.Header.Set("User-Agent", "curl/8")
	rec := httptest.NewRecorder()
	restricted.Public(rec, req)
	if rec.Code != 403 {
		t.Fatal("legacy explicit method restriction lost", rec.Code)
	}
	for _, method := range []string{"GE", "ET", "PO"} {
		request := httptest.NewRequestWithContext(context.Background(), method, "http://managed.test/api/items", nil)
		request.Host = "managed.test"
		request.Header.Set("User-Agent", "curl/8")
		response := httptest.NewRecorder()
		restricted.Public(response, request)
		if response.Code != 403 {
			t.Fatal("legacy partial method token accepted", method, response.Code)
		}
	}
}
