package app

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"testing"
)

// TestPolicySplitKeepsSeams pins the policy.go split (#407): data types live
// in policy_types.go, validation and normalization in policy_validation.go
// and storage reads and writes in policy_persistence.go, so a feature edits
// one seam at a time. Legacy functions over the size or complexity limits
// stay in policy.go until their own refactor.
func TestPolicySplitKeepsSeams(t *testing.T) {
	for _, name := range []string{"policy_types.go", "policy_validation.go", "policy_persistence.go"} {
		if info, e := os.Stat(name); e != nil || info.Size() == 0 {
			t.Errorf("%s must exist and hold its seam", name)
		}
	}
	src, e := os.ReadFile("policy.go")
	if e != nil {
		t.Fatal(e)
	}
	file, e := parser.ParseFile(gotoken.NewFileSet(), "policy.go", src, 0)
	if e != nil {
		t.Fatal(e)
	}
	moved := map[string]bool{
		"policySpec": true, "policySpecInput": true, "compiledPolicyBinding": true,
		"policyIdentityProblems": true, "policyGroupBudgetProblems": true,
		"normalizeAssignments": true, "checkPolicyComposition": true, "rejectUnknownPolicyKeys": true,
		"normalizeSavePolicy": true, "applyNewPolicyWebsocketDefaults": true, "narrowRefreshRules": true,
		"loadPolicySavePrior": true, "storePolicyRow": true, "recordPolicySave": true,
		"policyRuleCount": true, "viewRuleIDs": true, "checkAssignedRuleCapacity": true,
		"checkPolicyAssignments": true, "inheritSaveWebsocket": true, "replacePolicyAssignments": true,
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			if d.Tok == gotoken.TYPE {
				t.Errorf("policy.go declares a type; move it to policy_types.go")
			}
		case *ast.FuncDecl:
			if moved[d.Name.Name] {
				t.Errorf("policy.go declares %s; move it to its seam file", d.Name.Name)
			}
		}
	}
}
