package app

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"testing"
)

// TestAPISplitKeepsSeams pins the api.go split (#407): request identity, body
// decoding and error answers live in api_request.go, the application (site)
// area list and initial-policy helpers in api_sites.go and the certificate
// area list handlers in api_certificates.go, so a feature edits one area file
// at a time. Legacy functions over the size or complexity limits, or with a
// pre-existing lint finding, stay in api.go until their own refactor.
func TestAPISplitKeepsSeams(t *testing.T) {
	seamFiles := []string{"api_request.go", "api_sites.go", "api_certificates.go"}
	seams := map[string]string{
		"apiError": "api_request.go", "identity": "api_request.go", "endpoint": "api_request.go",
		"invalid": "api_request.go", "respondOperatorError": "api_request.go",
		"decode": "api_request.go", "decodeFailure": "api_request.go", "unknownJSONField": "api_request.go",
		"hash":            "api_request.go",
		"siteListColumns": "api_sites.go", "listSites": "api_sites.go",
		"resolveInitialPolicyID": "api_sites.go", "assignInitialPolicy": "api_sites.go",
		"listCertificates": "api_certificates.go", "listAccounts": "api_certificates.go",
		"listJobs": "api_certificates.go",
	}
	declared := map[string]string{}
	for _, name := range seamFiles {
		info, e := os.Stat(name)
		if e != nil || info.Size() == 0 {
			t.Errorf("%s must exist and hold its seam", name)
			continue
		}
		file, e := parser.ParseFile(gotoken.NewFileSet(), name, nil, 0)
		if e != nil {
			t.Fatal(e)
		}
		for _, decl := range file.Decls {
			record := func(ident string) {
				if previous, ok := declared[ident]; ok {
					t.Errorf("%s is declared in both %s and %s", ident, previous, name)
				}
				declared[ident] = name
			}
			switch d := decl.(type) {
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						record(s.Name.Name)
					case *ast.ValueSpec:
						for _, ident := range s.Names {
							record(ident.Name)
						}
					}
				}
			case *ast.FuncDecl:
				record(d.Name.Name)
			}
		}
	}
	for ident, want := range seams {
		if got := declared[ident]; got != want {
			t.Errorf("%s must be declared in %s, found in %q", ident, want, got)
		}
	}
	src, e := os.ReadFile("api.go")
	if e != nil {
		t.Fatal(e)
	}
	file, e := parser.ParseFile(gotoken.NewFileSet(), "api.go", src, 0)
	if e != nil {
		t.Fatal(e)
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			if d.Tok == gotoken.TYPE || d.Tok == gotoken.CONST {
				t.Errorf("api.go declares a type or constant; move it to its seam file")
			}
		case *ast.FuncDecl:
			if _, moved := seams[d.Name.Name]; moved {
				t.Errorf("api.go declares %s; move it to its seam file", d.Name.Name)
			}
		}
	}
}
