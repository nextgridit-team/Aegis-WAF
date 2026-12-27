package app

import (
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var sourceRuleNumberPattern = regexp.MustCompile(`(?:^|[^0-9A-Za-z])(9[0-9]{5})(?:[^0-9A-Za-z]|$)`)

// TestRuleNumbersExistInBundledSet fails when product code names a CRS rule
// number the bundled set no longer contains. Range bounds, sentinel values and
// historical fixture versions are not rule references.
func TestRuleNumbersExistInBundledSet(t *testing.T) {
	bundled, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	known := signatureIDs(bundled.Files)
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller path unavailable")
	}
	dir := filepath.Dir(self)
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	scanned := map[int]bool{}
	var missing []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		nums, e := sourceRuleNumbers(path)
		if e != nil {
			t.Fatal(e)
		}
		for id := range nums {
			if id%1000 == 0 || id == 948999 || id == 958999 || id == 999999 {
				continue
			}
			scanned[id] = true
			if !known[id] {
				missing = append(missing, fmt.Sprintf("%s: rule %d", entry.Name(), id))
			}
		}
	}
	if len(scanned) < 20 {
		t.Fatalf("scanned only %d rule numbers; source parsing regressed", len(scanned))
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("referenced rules are absent from the bundled CRS set:\n%s", strings.Join(missing, "\n"))
	}
	// Guard the extractor itself against a silently broken scanner.
	sample := filepath.Join(t.TempDir(), "sample.go")
	if e := os.WriteFile(sample, []byte("package sample\nconst rule = 999001\n"), 0o600); e != nil {
		t.Fatal(e)
	}
	nums, e := sourceRuleNumbers(sample)
	if e != nil || !nums[999001] {
		t.Fatalf("source rule number scanner missed a literal: %v %v", nums, e)
	}
}

func sourceRuleNumbers(path string) (map[int]bool, error) {
	set := gotoken.NewFileSet()
	file, e := parser.ParseFile(set, path, nil, 0)
	if e != nil {
		return nil, e
	}
	out := map[int]bool{}
	ast.Inspect(file, func(node ast.Node) bool {
		lit, ok := node.(*ast.BasicLit)
		if !ok {
			return true
		}
		switch lit.Kind {
		case gotoken.INT:
			if id, e := strconv.Atoi(lit.Value); e == nil && id >= 900000 && id <= 999999 {
				out[id] = true
			}
		case gotoken.STRING:
			value, e := strconv.Unquote(lit.Value)
			if e != nil {
				return true
			}
			for _, match := range sourceRuleNumberPattern.FindAllStringSubmatch(value, -1) {
				if id, e := strconv.Atoi(match[1]); e == nil {
					out[id] = true
				}
			}
		default:
		}
		return true
	})
	return out, nil
}
