package app

import (
	"net/http"
	"net/url"
	"testing"
)

// A statement behind a number meets two rules of the request path: the field
// declaration waiver (#230) is asked first, so a field declared as sql keeps
// its content type's waiver on such a value; then the statement waiver (#518)
// decides for every other exception. The same value in a field that is not
// declared as sql, in an undeclared field, or in another placement than the
// declared one keeps its weight and blocks.
func TestDeclaredSQLFieldKeepsNumberStatementWaiver(t *testing.T) {
	t.Parallel()
	a, runtime, options := richTextRuntime(t, "block")
	const path = "/api/query"
	value := "1 drop table members"
	escaped := url.QueryEscape(value)
	sqlForm := fieldDeclaration{PathPrefix: path, Location: "form", FieldName: "body", ContentType: "sql"}
	sqlQuery := fieldDeclaration{PathPrefix: path, Location: "query", FieldName: "body", ContentType: "sql"}

	cases := []struct {
		name         string
		declarations []fieldDeclaration
		request      *http.Request
		wantBlocked  bool
		wantDeclared bool
	}{
		{
			name:         "declared sql form field passes",
			declarations: []fieldDeclaration{sqlForm},
			request:      proseRequest("POST", path, "body="+escaped),
			wantDeclared: true,
		},
		{
			name:        "undeclared field with no declaration blocks",
			request:     proseRequest("POST", path, "body="+escaped),
			wantBlocked: true,
		},
		{
			name:         "field not named by the declaration blocks",
			declarations: []fieldDeclaration{{PathPrefix: path, Location: "form", FieldName: "note", ContentType: "sql"}},
			request:      proseRequest("POST", path, "note=hi&body="+escaped),
			wantBlocked:  true,
		},
		{
			name:         "field declared shell blocks",
			declarations: []fieldDeclaration{{PathPrefix: path, Location: "form", FieldName: "body", ContentType: "shell"}},
			request:      proseRequest("POST", path, "body="+escaped),
			wantBlocked:  true,
		},
		{
			name:         "field declared rich-text blocks",
			declarations: []fieldDeclaration{{PathPrefix: path, Location: "form", FieldName: "body", ContentType: "rich-text"}},
			request:      proseRequest("POST", path, "body="+escaped),
			wantBlocked:  true,
		},
		{
			name:         "sql declared for the form, value in the query blocks",
			declarations: []fieldDeclaration{sqlForm},
			request:      proseRequest("POST", path+"?body="+escaped, "body=hi"),
			wantBlocked:  true,
		},
		{
			name:         "sql declared for the query, value in the form blocks",
			declarations: []fieldDeclaration{sqlQuery},
			request:      proseRequest("POST", path+"?body=hi", "body="+escaped),
			wantBlocked:  true,
		},
		{
			name:         "sql declared for both placements passes",
			declarations: []fieldDeclaration{sqlForm, sqlQuery},
			request:      proseRequest("POST", path+"?body="+escaped, "body=hi"),
			wantDeclared: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result, blocked, status := a.declared(t, runtime, options, tc.declarations, tc.request)
			if blocked != tc.wantBlocked {
				t.Fatalf("blocked=%v want %v (status %d): %+v", blocked, tc.wantBlocked, status, result)
			}
			if tc.wantBlocked && status != http.StatusForbidden {
				t.Errorf("status=%d want 403: %+v", status, result)
			}
			if tc.wantDeclared && len(result.FieldDeclarationWaivers) == 0 {
				t.Errorf("the declaration did not claim the value: %+v", result)
			}
		})
	}
}
