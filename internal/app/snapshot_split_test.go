package app

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"testing"
)

// TestSnapshotSplitKeepsSeams pins the snapshot split (#407): buildSnapshot
// and the section registry live in snapshot_build.go, certificate loading in
// snapshot_certificates.go and application route building in
// snapshot_sites.go, so a snapshot feature edits its area file and app.go
// only wires the application.
func TestSnapshotSplitKeepsSeams(t *testing.T) {
	seamFiles := []string{"snapshot_build.go", "snapshot_certificates.go", "snapshot_sites.go"}
	seams := map[string]string{
		"buildSnapshot":            "snapshot_build.go",
		"registerSnapshotSection":  "snapshot_build.go",
		"orderedSnapshotSections":  "snapshot_build.go",
		"loadSnapshotCertificates": "snapshot_certificates.go",
		"warnSkippedCertificates":  "snapshot_certificates.go",
		"scanSnapshotCertificate":  "snapshot_certificates.go",
		"loadSnapshotSites":        "snapshot_sites.go",
		"addSnapshotSite":          "snapshot_sites.go",
		"snapshotRoute":            "snapshot_sites.go",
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
	src, e := os.ReadFile("app.go")
	if e != nil {
		t.Fatal(e)
	}
	file, e := parser.ParseFile(gotoken.NewFileSet(), "app.go", src, 0)
	if e != nil {
		t.Fatal(e)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if _, moved := seams[fn.Name.Name]; moved {
			t.Errorf("app.go declares %s; move it to its seam file", fn.Name.Name)
		}
	}
}

// TestSnapshotSectionsBuildInDependencyOrder pins the section-builder list the
// snapshot build runs: each area registers once, orders are distinct, and the
// sections whose output later sections read keep their relative order.
func TestSnapshotSectionsBuildInDependencyOrder(t *testing.T) {
	sections := orderedSnapshotSections()
	if len(sections) == 0 {
		t.Fatal("no snapshot sections registered")
	}
	index := map[string]int{}
	for i, section := range sections {
		if section.build == nil {
			t.Errorf("snapshot section %q has no builder", section.name)
		}
		if previous, ok := index[section.name]; ok {
			t.Errorf("snapshot section %q is registered at positions %d and %d", section.name, previous, i)
		}
		index[section.name] = i
		if i > 0 && sections[i-1].order == section.order {
			t.Errorf("snapshot sections %q and %q share order %d", sections[i-1].name, section.name, section.order)
		}
	}
	required := []string{
		"certificates", "sites", "rate state", "policies", "protection",
		"canary credentials", "policy bindings", "temporary blocks", "emergency rules",
		"canaries", "rule set watches", "deception actions", "managed signatures",
		"geo", "local geo", "application access", "application declarations",
		"API contracts", "API contract enforcement",
	}
	for _, name := range required {
		if _, ok := index[name]; !ok {
			t.Errorf("snapshot section %q is not registered", name)
		}
	}
	dependencies := [][2]string{
		{"certificates", "sites"},
		{"sites", "deception actions"},
		{"policies", "policy bindings"},
		{"protection", "policy bindings"},
		{"canary credentials", "policy bindings"},
		{"policy bindings", "deception actions"},
	}
	for _, pair := range dependencies {
		before, okBefore := index[pair[0]]
		after, okAfter := index[pair[1]]
		if !okBefore || !okAfter {
			continue
		}
		if before > after {
			t.Errorf("snapshot section %q must run before %q", pair[0], pair[1])
		}
	}
}
