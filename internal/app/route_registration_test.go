package app

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"strings"
	"testing"
)

// TestManagementRegistersNoRoutes pins the route-registration split (#407):
// Management builds the mux from the area registrars and adds no route of
// its own, so a new route lives in its area's route registration and a
// feature branch never edits the shared builder.
func TestManagementRegistersNoRoutes(t *testing.T) {
	entries, e := os.ReadDir(".")
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, e := os.ReadFile(name)
		if e != nil {
			t.Fatal(e)
		}
		if !strings.Contains(string(src), "Management(") {
			continue
		}
		file, e := parser.ParseFile(gotoken.NewFileSet(), name, src, 0)
		if e != nil {
			t.Fatal(e)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "Management" || fn.Recv == nil {
				continue
			}
			found = true
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "HandleFunc" || sel.Sel.Name == "Handle") {
					t.Errorf("%s: Management registers a route itself; move it to its area's route registrar and register that registrar from init", name)
				}
				return true
			})
		}
	}
	if !found {
		t.Fatal("no method Management found; the route-registration split cannot be checked")
	}
}
