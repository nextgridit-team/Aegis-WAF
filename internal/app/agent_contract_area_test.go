package app

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAgentManagementContractMatchesAreaFiles proves the served contract is
// exactly the area files on disk: the files matching [0-9][0-9]-*.md under
// docs/management-api/, concatenated in numeric name order (#404), with each
// file's soft-wrapped prose lines joined as the contract serves them (#847).
// This is the replacement for the old generate-management-contract.py --check:
// with the generated twins gone, the guarantee that remains is that the
// runtime concatenation loses, reorders or duplicates nothing the area files
// carry.
func TestAgentManagementContractMatchesAreaFiles(t *testing.T) {
	dir := filepath.Join("..", "..", "docs", "management-api")
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatalf("read the area directory: %v", e)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !areaFileName(name) {
			continue
		}
		if filepath.Ext(name) != ".md" {
			continue
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		t.Fatal("no area files match docs/management-api/[0-9][0-9]-*.md")
	}
	// os.ReadDir returns entries sorted by name, which for the two-digit
	// numbering is the concatenation order.
	var b strings.Builder
	for _, name := range names {
		data, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatalf("read %s: %v", name, e)
		}
		if len(data) == 0 {
			t.Fatalf("area file is empty: %s", name)
		}
		b.WriteString(unwrapContractFile(string(data)))
	}
	if b.String() != agentManagementContract {
		t.Fatal("the served contract does not equal the area files concatenated in name order")
	}
}

// TestManagementContractTextUnchangedBySentenceSplit proves the served
// contract still carries the same text as the area files the default branch
// serves, after the area files were split one sentence per line (#847): with
// every run of white space collapsed to one space, so line breaks do not
// count, its SHA-256 equals the digest of the default branch's area files
// concatenated in name order and collapsed the same way, including the text
// the default branch added while the branch was open (#817 and the merges
// after it), the statement-reader sentences of this change (#777), the
// change-attribution sentences the default branch added to the rule, policy
// and audit reads (#843), the canary rollback text the default branch added
// (#860), and the graphql literal-inspection sentences the default branch
// added (#863). The digest was taken over that served contract with
// the same white-space collapse, one line of Go: sha256 of
// strings.Join(strings.Fields(contract), " ").
func TestManagementContractTextUnchangedBySentenceSplit(t *testing.T) {
	const before = "92758425a6e4400d222a2cfb73ce86a5df077bbfd4323802cdaacd82ff5e4f02"
	normalized := strings.Join(strings.Fields(agentManagementContract), " ")
	sum := sha256.Sum256([]byte(normalized))
	if got := fmt.Sprintf("%x", sum); got != before {
		t.Fatalf("contract text changed: digest %s, want %s", got, before)
	}
}

// TestManagementContractJoinsSentenceLines proves the served contract joins
// the sentence lines the area files carry (#847): a contract that still held
// them would show soft-wrapped prose lines, and the paragraph that used to be
// one line would break after a sentence.
func TestManagementContractJoinsSentenceLines(t *testing.T) {
	if unwrapContractFile(agentManagementContract) != agentManagementContract {
		t.Fatal("the served contract still carries soft-wrapped prose lines")
	}
	if !strings.Contains(agentManagementContract, "`verified_crawler_rdns`. Verification is bounded:") {
		t.Fatal("a multi-sentence paragraph is not joined into one line in the served contract")
	}
	if strings.Contains(agentManagementContract, "\nDashboard adds `response_statuses`") {
		t.Fatal("a list item continuation line reaches the served contract unjoined")
	}
}

// TestUnwrapContractFile pins the joining the served contract applies to the
// area files: prose lines continue their paragraph, list items continue their
// item, and table rows, headings, blank lines and code blocks keep their own
// lines and bytes.
func TestUnwrapContractFile(t *testing.T) {
	const split = `# Area

First sentence of the paragraph.
Second sentence of the paragraph.

- First item sentence.
  Second item sentence.
- Another item.

1. Numbered first sentence.
   Numbered second sentence.

| Operation | Scope |
| --- | --- |
| GET /sites | read |

~~~json
{
  "key": "value"
}
~~~

Last paragraph.
`
	const want = `# Area

First sentence of the paragraph. Second sentence of the paragraph.

- First item sentence. Second item sentence.
- Another item.

1. Numbered first sentence. Numbered second sentence.

| Operation | Scope |
| --- | --- |
| GET /sites | read |

~~~json
{
  "key": "value"
}
~~~

Last paragraph.
`
	if got := unwrapContractFile(split); got != want {
		t.Fatalf("unwrapped contract file:\n%q\nwant:\n%q", got, want)
	}
}

// TestAgentManagementContractSections pins the contract structure the tooling
// relies on: the # preamble is present, the MCP operation index section
// extracts, and the split of #404 left every area documented under a ##
// header.
func TestAgentManagementContractSections(t *testing.T) {
	if !strings.HasPrefix(agentManagementContract, "# Management API\n") {
		t.Fatal("the contract lost its # Management API preamble")
	}
	index, docs := contractSections()
	if !strings.HasPrefix(index, "## MCP operation index") {
		t.Fatal("the MCP operation index section no longer extracts")
	}
	if len(docs) < 10 {
		t.Fatalf("documentation sections: %d (expected one per area)", len(docs))
	}
	for i, doc := range docs {
		if i == 0 && strings.HasPrefix(doc, "# Management API") {
			continue // the # preamble is the first documentation section
		}
		if !strings.HasPrefix(doc, "## ") {
			t.Fatal("a documentation section does not start with a ## header")
		}
	}
}
