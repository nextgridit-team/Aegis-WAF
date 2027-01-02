package app

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"testing"
)

// TestManagedInspectionSplitKeepsSeams pins the managed inspection pipeline
// split (#453): the buffered-signature-body reader, the interruption helper,
// the request stage, the parameter exclusions, the body stage, the prose
// decision and the XML stage each live in their own file, with
// managed_inspection.go as the driver so a feature edits one stage file at a
// time. Three functions carry pre-existing cyclomatic-complexity findings and
// stay in the driver file untouched, because a verbatim move would count
// every line of the new file as changed.
func TestManagedInspectionSplitKeepsSeams(t *testing.T) {
	seamFiles := []string{
		"managed_inspection_reader.go",
		"managed_inspection_interruption.go",
		"managed_inspection_request.go",
		"managed_inspection_exclusions.go",
		"managed_inspection_body.go",
		"managed_inspection_prose.go",
		"managed_inspection_xml.go",
	}
	seams := map[string]string{
		"bufferedSignatureBody":    "managed_inspection_reader.go",
		"managedInterruption":      "managed_inspection_interruption.go",
		"fedRequestHeader":         "managed_inspection_request.go",
		"inspectRequest":           "managed_inspection_request.go",
		"exceptionScope":           "managed_inspection_request.go",
		"runCollectors":            "managed_inspection_request.go",
		"tune":                     "managed_inspection_request.go",
		"collectRequestArguments":  "managed_inspection_request.go",
		"feedRequestHeaders":       "managed_inspection_request.go",
		"addFedHeader":             "managed_inspection_request.go",
		"inspectHeaders":           "managed_inspection_request.go",
		"applyParameterExclusions": "managed_inspection_exclusions.go",
		"foldedParameterConflict":  "managed_inspection_exclusions.go",
		"managedInspectionBody":    "managed_inspection_body.go",
		"rejectMultipartLimit":     "managed_inspection_body.go",
		"inspectedBody":            "managed_inspection_body.go",
		"readInspectedBody":        "managed_inspection_body.go",
		"finishBody":               "managed_inspection_body.go",
		"waiverModes":              "managed_inspection_prose.go",
		"decideThreshold":          "managed_inspection_prose.go",
		"inspectXMLBody":           "managed_inspection_xml.go",
	}
	legacy := []string{"inspectManaged", "inspectBody", "inspectLiterals"}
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
				if d.Name.Name == "init" {
					continue
				}
				record(d.Name.Name)
			}
		}
	}
	for ident, want := range seams {
		if got := declared[ident]; got != want {
			t.Errorf("%s must be declared in %s, found in %q", ident, want, got)
		}
	}
	src, e := os.ReadFile("managed_inspection.go")
	if e != nil {
		t.Fatal(e)
	}
	file, e := parser.ParseFile(gotoken.NewFileSet(), "managed_inspection.go", src, 0)
	if e != nil {
		t.Fatal(e)
	}
	kept := map[string]bool{}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if _, moved := seams[s.Name.Name]; moved {
						t.Errorf("managed_inspection.go declares %s; move it to its seam file", s.Name.Name)
					}
				case *ast.ValueSpec:
					for _, ident := range s.Names {
						if _, moved := seams[ident.Name]; moved {
							t.Errorf("managed_inspection.go declares %s; move it to its seam file", ident.Name)
						}
					}
				}
			}
		case *ast.FuncDecl:
			if _, moved := seams[d.Name.Name]; moved {
				t.Errorf("managed_inspection.go declares %s; move it to its seam file", d.Name.Name)
			}
			kept[d.Name.Name] = true
		}
	}
	for _, name := range legacy {
		if !kept[name] {
			t.Errorf("managed_inspection.go must keep %s until its own refactor", name)
		}
	}
}
