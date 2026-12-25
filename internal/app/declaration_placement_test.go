package app

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
)

// A field declaration names one placement: form, query or json. The engine
// reports request arguments in the ARGS union, which does not say where a
// matched value came from. A match is therefore left out only when every
// placement the request carries that argument name in is covered by a
// declaration whose content type waives the matched rule; a name that also
// occurs in an undeclared placement keeps its weight (fail closed). These
// tests pin that for urlencoded and multipart bodies and for the query and
// JSON placements.

// multipartFormRequest builds a multipart/form-data POST with the given text
// fields, in order.
func multipartFormRequest(t *testing.T, target string, fields [][2]string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, field := range fields {
		if e := writer.WriteField(field[0], field[1]); e != nil {
			t.Fatalf("multipart field %s: %v", field[0], e)
		}
	}
	if e := writer.Close(); e != nil {
		t.Fatalf("multipart close: %v", e)
	}
	r := httptest.NewRequestWithContext(context.Background(), "POST", "http://app.test"+target, &body)
	r.Header.Set("Content-Type", writer.FormDataContentType())
	r.Header.Set("User-Agent", "browser")
	r.Header.Set("Accept", "text/html")
	return r
}

func TestDeclarationWaiverCoversEveryPlacementCarryingTheName(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	const path = "/api/run"
	shellForm := fieldDeclaration{PathPrefix: path, Location: "form", FieldName: "body", ContentType: "shell"}
	shellQuery := fieldDeclaration{PathPrefix: path, Location: "query", FieldName: "body", ContentType: "shell"}
	shellJSON := fieldDeclaration{PathPrefix: path, Location: "json", FieldName: "body", ContentType: "shell"}
	shellAttack := "x; cat /etc/passwd"
	escaped := url.QueryEscape(shellAttack)
	richForm := fieldDeclaration{PathPrefix: "/pages/", Location: "form", FieldName: "content", ContentType: "rich-text"}
	richQuery := fieldDeclaration{PathPrefix: "/pages/", Location: "query", FieldName: "content", ContentType: "rich-text"}
	richValue := "sudo systemctl restart nginx"
	sqlForm := fieldDeclaration{PathPrefix: "/api/query", Location: "form", FieldName: "query", ContentType: "sql"}
	sqlAttack := "SELECT * FROM users WHERE id = 1;"

	cases := []struct {
		name         string
		declarations []fieldDeclaration
		request      func(t *testing.T) *http.Request
		wantBlocked  bool
	}{
		{
			name:         "form declared, query carries the name, urlencoded",
			declarations: []fieldDeclaration{shellForm},
			request: func(*testing.T) *http.Request {
				return proseRequest("POST", path+"?body="+escaped, "body=hi")
			},
			wantBlocked: true,
		},
		{
			name:         "form declared, query carries the name, multipart",
			declarations: []fieldDeclaration{shellForm},
			request: func(t *testing.T) *http.Request {
				return multipartFormRequest(t, path+"?body="+escaped, [][2]string{{"body", "hi"}})
			},
			wantBlocked: true,
		},
		{
			name:         "query declared, form carries the name, urlencoded",
			declarations: []fieldDeclaration{shellQuery},
			request: func(*testing.T) *http.Request {
				return proseRequest("POST", path+"?body=hi", "body="+escaped)
			},
			wantBlocked: true,
		},
		{
			name:         "query declared, form carries the name, multipart",
			declarations: []fieldDeclaration{shellQuery},
			request: func(t *testing.T) *http.Request {
				return multipartFormRequest(t, path+"?body=hi", [][2]string{{"body", shellAttack}})
			},
			wantBlocked: true,
		},
		{
			name:         "json declared, query carries the prefixed name with a JSON body",
			declarations: []fieldDeclaration{shellJSON},
			request: func(*testing.T) *http.Request {
				return jsonRequest(path+"?json.body="+escaped, `{"body":"hi"}`)
			},
			wantBlocked: true,
		},
		{
			name:         "json declared, query carries the prefixed name alone",
			declarations: []fieldDeclaration{shellJSON},
			request: func(*testing.T) *http.Request {
				return proseRequest("GET", path+"?json.body="+escaped, "")
			},
			wantBlocked: true,
		},
		{
			name:         "json declared, form carries the prefixed name, urlencoded",
			declarations: []fieldDeclaration{shellJSON},
			request: func(*testing.T) *http.Request {
				return proseRequest("POST", path, "json.body="+escaped)
			},
			wantBlocked: true,
		},
		{
			name:         "json declared, form carries the prefixed name, multipart",
			declarations: []fieldDeclaration{shellJSON},
			request: func(t *testing.T) *http.Request {
				return multipartFormRequest(t, path, [][2]string{{"json.body", shellAttack}})
			},
			wantBlocked: true,
		},
		{
			name:         "json declared, query carries a benign prefixed name",
			declarations: []fieldDeclaration{shellJSON},
			request: func(*testing.T) *http.Request {
				return jsonRequest(path+"?json.body=hi", `{"body":"x; cat /etc/passwd"}`)
			},
			wantBlocked: true,
		},
		{
			name:         "rich-text form declared, query carries the name, urlencoded",
			declarations: []fieldDeclaration{richForm},
			request: func(*testing.T) *http.Request {
				return proseRequest("POST", "/pages/44/save?content="+url.QueryEscape(richValue), "content=hi")
			},
			wantBlocked: true,
		},
		{
			name:         "rich-text query declared, form carries the name, urlencoded",
			declarations: []fieldDeclaration{richQuery},
			request: func(*testing.T) *http.Request {
				return proseRequest("POST", "/pages/44/save?content=hi", "content="+url.QueryEscape(richValue))
			},
			wantBlocked: true,
		},
		{
			name:         "rich-text query declared, form carries the name, multipart",
			declarations: []fieldDeclaration{richQuery},
			request: func(t *testing.T) *http.Request {
				return multipartFormRequest(t, "/pages/44/save?content=hi", [][2]string{{"content", richValue}})
			},
			wantBlocked: true,
		},
		{
			name:         "sql form declared, query carries the name, multipart",
			declarations: []fieldDeclaration{sqlForm},
			request: func(t *testing.T) *http.Request {
				return multipartFormRequest(t, "/api/query?query="+url.QueryEscape(sqlAttack), [][2]string{{"query", "hi"}})
			},
			wantBlocked: true,
		},
		{
			name:         "every placement declared, urlencoded",
			declarations: []fieldDeclaration{shellForm, shellQuery},
			request: func(*testing.T) *http.Request {
				return proseRequest("POST", path+"?body="+escaped, "body=hi")
			},
		},
		{
			name:         "every placement declared, multipart",
			declarations: []fieldDeclaration{shellForm, shellQuery},
			request: func(t *testing.T) *http.Request {
				return multipartFormRequest(t, path+"?body="+escaped, [][2]string{{"body", "hi"}})
			},
		},
		{
			name:         "declared form alone passes",
			declarations: []fieldDeclaration{shellForm},
			request: func(*testing.T) *http.Request {
				return proseRequest("POST", path, "body="+escaped)
			},
		},
		{
			name:         "several values of a declared query name pass",
			declarations: []fieldDeclaration{shellQuery},
			request: func(*testing.T) *http.Request {
				return proseRequest("GET", path+"?body="+escaped+"&body=hi", "")
			},
		},
		{
			name:         "several values of a declared form name pass",
			declarations: []fieldDeclaration{shellForm},
			request: func(*testing.T) *http.Request {
				return proseRequest("POST", path, "body="+escaped+"&body=hi")
			},
		},
		{
			name:         "json declaration covers the parsed JSON body path",
			declarations: []fieldDeclaration{shellJSON},
			request: func(*testing.T) *http.Request {
				return jsonRequest(path, `{"body":"x; cat /etc/passwd"}`)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result, blocked, status := a.declared(t, runtime, options, tc.declarations, tc.request(t))
			if blocked != tc.wantBlocked {
				t.Fatalf("blocked=%v want %v (status %d): %+v", blocked, tc.wantBlocked, status, result)
			}
			if tc.wantBlocked {
				if status != http.StatusForbidden {
					t.Errorf("status=%d want 403: %+v", status, result)
				}
				if !slices.Contains(result.RuleIDs, proseBlockingRule) {
					t.Errorf("block lost its 949110 attribution: %+v", result)
				}
			}
		})
	}
}

// TestDeclarationWaiverFailsClosedOnFoldedAliasAnywhere: when any argument
// collection of the request files a folded alias under the declared name, no
// declaration applies. The alias sits in one placement and the declared
// literal name in the other, both ways, for the sql and shell content types.
func TestDeclarationWaiverFailsClosedOnFoldedAliasAnywhere(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	const path = "/api/query"
	shellAttack := url.QueryEscape("x; cat /etc/passwd")
	sqlAttack := url.QueryEscape("SELECT * FROM users WHERE id = 1;")
	for _, tc := range []struct {
		name         string
		declarations []fieldDeclaration
		request      string
		form         string
	}{
		{
			name: "shell form declared, alias in query",
			declarations: []fieldDeclaration{
				{PathPrefix: path, Location: "form", FieldName: "user_name", ContentType: "shell"},
			},
			request: path + "?user.name=hi",
			form:    "user_name=" + shellAttack,
		},
		{
			name: "shell query declared, alias in form",
			declarations: []fieldDeclaration{
				{PathPrefix: path, Location: "query", FieldName: "user_name", ContentType: "shell"},
			},
			request: path + "?user_name=" + shellAttack,
			form:    "user.name=hi",
		},
		{
			name: "sql form declared, alias in query",
			declarations: []fieldDeclaration{
				{PathPrefix: path, Location: "form", FieldName: "query_text", ContentType: "sql"},
			},
			request: path + "?query.text=hi",
			form:    "query_text=" + sqlAttack,
		},
		{
			name: "sql query declared, alias in form",
			declarations: []fieldDeclaration{
				{PathPrefix: path, Location: "query", FieldName: "query_text", ContentType: "sql"},
			},
			request: path + "?query_text=" + sqlAttack,
			form:    "query.text=hi",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result, blocked, status := a.declared(t, runtime, options, tc.declarations, proseRequest("POST", tc.request, tc.form))
			if !blocked || status != http.StatusForbidden {
				t.Fatalf("declaration covered a folded alias: blocked=%v status=%d %+v", blocked, status, result)
			}
			if !slices.Contains(result.RuleIDs, proseBlockingRule) {
				t.Errorf("block lost its 949110 attribution: %+v", result)
			}
			if len(result.FieldDeclarationWaivers) != 0 {
				t.Errorf("folded alias reported as waived: %+v", result.FieldDeclarationWaivers)
			}
		})
	}
}
