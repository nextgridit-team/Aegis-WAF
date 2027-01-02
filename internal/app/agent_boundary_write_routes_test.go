package app

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"strings"
	"testing"
)

// TestAgentKeyTightenWriteRoutesGuarded walks the tighten-only write
// allowlist (#224) and proves each route reaches a named boundary guard
// from its registered handler, so a route added to agentTightenWriteRoutes
// without its guard fails here instead of in review. Routes that need no
// guard — one that creates a disabled draft and two read-only evaluations —
// carry an empty guard list with the reason in the table.
func TestAgentKeyTightenWriteRoutesGuarded(t *testing.T) {
	t.Parallel()
	guards := map[string][]string{
		"POST /api/rules":                                      {}, // creates a disabled draft; nothing is in effect yet
		"PUT /api/rules/{id}":                                  {"agentOwnRule", "refuseRuleChangeUnderForeignEntry", "tightenRuleEdit"},
		"DELETE /api/rules/{id}":                               {"agentOwnRule"},
		"POST /api/rules/replay":                               {}, // read-only evaluation over retained samples
		"POST /api/protection-check":                           {}, // read-only evaluation over maintained samples
		"POST /api/rules/{id}/activate":                        {"tightenRuleActivation", "refuseActivationSpecChangeUnderForeignEntry", "agentCheckActivationCaps"},
		"POST /api/rules/{id}/disable":                         {"agentOwnRule"},
		"POST /api/rules/{id}/rollback":                        {"agentOwnRule", "refuseRuleChangeUnderForeignEntry"}, // the weaker-action refusal is inline in rollbackRule
		"PUT /api/policies/{id}":                               {"tightenPolicySave", "refuseRuleChangeUnderForeignEntry"},
		"POST /api/policies/{id}/edits":                        {"tightenPolicySave", "refuseRuleChangeUnderForeignEntry"},
		"POST /api/temporary-blocks":                           {"temporaryBlockAgentPolicy"},
		"POST /api/temporary-blocks/{id}/cancel":               {"agentOwnsRow"},
		"POST /api/attacker-group-actions/preview":             {}, // read-only preview over retained rows
		"POST /api/attacker-group-actions":                     {"attackerGroupAgentCaps"},
		"POST /api/attacker-group-actions/{id}/extend":         {"agentOwnsRow", "attackerGroupAgentExtendTTL"},
		"POST /api/attacker-group-actions/{id}/end":            {"agentOwnsRow"},
		"POST /api/attacker-group-actions/{id}/members":        {"agentOwnsRow", "attackerGroupAgentCaps"},
		"POST /api/attacker-group-actions/{id}/members/remove": {"agentOwnsRow"},
		"POST /api/emergency-rules":                            {"emergencyRuleAgentTTLPolicy", "emergencyRuleAgentActiveCaps"},
		"POST /api/emergency-rules/{id}/extend":                {"agentOwnsRow", "emergencyRuleAgentTTLPolicy"},
		"POST /api/emergency-rules/{id}/make-permanent":        {"agentRefuseTightenOnly"},
		"POST /api/emergency-rules/{id}/cancel":                {"agentOwnsRow"},
	}
	files, funcs, e := parsePackageSources()
	if e != nil {
		t.Fatal(e)
	}
	handlers := registeredHandlers(files)
	for pattern := range agentTightenWriteRoutes {
		want, ok := guards[pattern]
		if !ok {
			t.Errorf("route %q has no guard classification; add the guard it enforces or record why none is needed", pattern)
			continue
		}
		handler, ok := handlers[pattern]
		if !ok {
			t.Errorf("route %q is not registered through a.wrap with a named handler; classify it here manually", pattern)
			continue
		}
		reachable := callClosure(funcs, handler)
		for _, guard := range want {
			if _, ok := funcs[guard]; !ok {
				t.Errorf("guard %q for route %q does not exist", guard, pattern)
				continue
			}
			if !reachable[guard] {
				t.Errorf("route %q (handler %s) does not reach guard %q", pattern, handler, guard)
			}
		}
	}
	for pattern := range guards {
		if !agentTightenWriteRoutes[pattern] {
			t.Errorf("guard classification %q names a route outside agentTightenWriteRoutes", pattern)
		}
	}
}

// parsePackageSources parses every non-test source file of the package and
// indexes its function declarations by name.
func parsePackageSources() ([]*ast.File, map[string]*ast.FuncDecl, error) {
	entries, e := os.ReadDir(".")
	if e != nil {
		return nil, nil, e
	}
	var files []*ast.File
	funcs := map[string]*ast.FuncDecl{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, e := os.ReadFile(name)
		if e != nil {
			return nil, nil, e
		}
		file, e := parser.ParseFile(gotoken.NewFileSet(), name, src, 0)
		if e != nil {
			return nil, nil, e
		}
		files = append(files, file)
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
				funcs[fn.Name.Name] = fn
			}
		}
	}
	return files, funcs, nil
}

// registeredHandlers maps each registered route pattern to the named
// handler its registration passes to a.wrap.
func registeredHandlers(files []*ast.File) map[string]string {
	handlers := map[string]string{}
	for _, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				if pattern, handler, ok := wrappedRoute(node); ok {
					handlers[pattern] = handler
				}
				return true
			})
		}
	}
	return handlers
}

// wrappedRoute reads one m.HandleFunc(pattern, a.wrap(..., a.handler))
// registration, returning the pattern and the handler's name.
func wrappedRoute(node ast.Node) (pattern, handler string, ok bool) {
	call, ok := node.(*ast.CallExpr)
	if !ok {
		return "", "", false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "HandleFunc" || len(call.Args) < 2 {
		return "", "", false
	}
	literal, ok := call.Args[0].(*ast.BasicLit)
	if !ok || len(literal.Value) < 2 {
		return "", "", false
	}
	wrap, ok := call.Args[len(call.Args)-1].(*ast.CallExpr)
	if !ok {
		return "", "", false
	}
	wrapSel, ok := wrap.Fun.(*ast.SelectorExpr)
	if !ok || wrapSel.Sel.Name != "wrap" || len(wrap.Args) == 0 {
		return "", "", false
	}
	handlerSel, ok := wrap.Args[len(wrap.Args)-1].(*ast.SelectorExpr)
	if !ok {
		return "", "", false
	}
	return strings.Trim(literal.Value, "`\""), handlerSel.Sel.Name, true
}

// callClosure returns every package-local function name reachable from
// start through calls, method selectors included by name.
func callClosure(funcs map[string]*ast.FuncDecl, start string) map[string]bool {
	reachable := map[string]bool{}
	pending := []string{start}
	for len(pending) > 0 {
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if reachable[name] {
			continue
		}
		reachable[name] = true
		fn, ok := funcs[name]
		if !ok {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			var called string
			switch fun := call.Fun.(type) {
			case *ast.Ident:
				called = fun.Name
			case *ast.SelectorExpr:
				called = fun.Sel.Name
			}
			if _, ok := funcs[called]; ok && !reachable[called] {
				pending = append(pending, called)
			}
			return true
		})
	}
	return reachable
}
