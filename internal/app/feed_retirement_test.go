package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

// retirementJSON marshals a fixture value or fails the test.
func retirementJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

// decodeRetirementJSON decodes a fixture value or fails the test.
func decodeRetirementJSON(t *testing.T, raw []byte, target any) {
	t.Helper()
	if e := json.Unmarshal(raw, target); e != nil {
		t.Fatal(e)
	}
}

// retirementRulePair returns two real community rule files rewritten as rule
// schema 2: old is retired in favour of successor. Neither file is modified on
// disk; the bytes are built for the archive.
func retirementRulePair(t *testing.T, files map[string][]byte, oldID, newID string) ([]byte, []byte) {
	t.Helper()
	oldRaw, ok := files[oldID+".json"]
	if !ok {
		t.Fatalf("missing fixture rule %s", oldID)
	}
	newRaw, ok := files[newID+".json"]
	if !ok {
		t.Fatalf("missing fixture rule %s", newID)
	}
	var retired, successor map[string]any
	decodeRetirementJSON(t, oldRaw, &retired)
	decodeRetirementJSON(t, newRaw, &successor)
	retired["schema_version"] = 2
	retired["deprecated_by"] = newID
	successor["schema_version"] = 2
	successor["supersedes"] = []string{oldID}
	oldOut, e := json.Marshal(retired)
	if e != nil {
		t.Fatal(e)
	}
	newOut, e := json.Marshal(successor)
	if e != nil {
		t.Fatal(e)
	}
	return oldOut, newOut
}

// selectionManifest builds a schema-5 descriptor for the archive.
func selectionManifest(t *testing.T, archive []byte, count int, recommended []string) ruleManifest {
	t.Helper()
	sum := sha256.Sum256(archive)
	return ruleManifest{
		SchemaVersion: 5,
		Name:          "Retirement fixture",
		Revision:      1,
		Package:       &cataloguePackage{Path: "rules.zip", SHA256: hex.EncodeToString(sum[:]), RuleCount: count, SizeBytes: int64(len(archive))},
		Selection:     &releaseSelection{Recommended: recommended, Rationale: "Test selection."},
	}
}

// selectionMemberJSON renders the selection document packed inside a schema-5
// archive.
func selectionMemberJSON(t *testing.T, recommended []string) []byte {
	t.Helper()
	return retirementJSON(t, releaseSelection{Recommended: recommended, Rationale: "Test selection."})
}

// parseRetirementArchive parses a package of the given rules against a schema-5
// descriptor whose selection is recommended, returning the parse error.
func parseRetirementArchive(t *testing.T, rules map[string][]byte, recommended []string) error {
	t.Helper()
	names, contents := []string{}, [][]byte{}
	for id, raw := range rules {
		names = append(names, "rules/"+id+".json")
		contents = append(contents, raw)
	}
	names = append(names, selectionMemberName)
	contents = append(contents, selectionMemberJSON(t, recommended))
	archive := testArchive(t, names, contents, false)
	manifest := selectionManifest(t, archive, len(rules), recommended)
	_, _, e := parseCataloguePackage(context.Background(), manifest, archive)
	return e
}

// TestSelectionArchiveDocumentRequired proves a schema-5 package must carry
// the selection document and only a schema-5 descriptor may accept it, so an
// official release cannot be replayed as an older schema that skips curation.
func TestSelectionArchiveDocumentRequired(t *testing.T) {
	_, files := communityFixture(t)
	const id = "kev-ahsay-fromservlet-bypass"
	archive := testArchive(t, []string{"rules/" + id + ".json"}, [][]byte{files[id+".json"]}, false)
	manifest := selectionManifest(t, archive, 1, []string{id})
	if _, _, e := parseCataloguePackage(context.Background(), manifest, archive); e == nil || !strings.Contains(e.Error(), "selection") {
		t.Fatalf("schema-5 package without a selection document accepted: %v", e)
	}
	names := []string{"rules/" + id + ".json", selectionMemberName}
	contents := [][]byte{files[id+".json"], selectionMemberJSON(t, []string{id})}
	withSelection := testArchive(t, names, contents, false)
	if _, _, e := parseCataloguePackage(context.Background(), packageDescriptor(withSelection, 1), withSelection); e == nil {
		t.Fatal("selection document accepted under a schema-3 descriptor")
	}
}

func TestCatalogueRetirementValidation(t *testing.T) {
	_, files := communityFixture(t)
	const oldID, newID = "kev-ahsay-fromservlet-bypass", "kev-biotime-file-traversal"
	oldRaw, newRaw := retirementRulePair(t, files, oldID, newID)
	if e := parseRetirementArchive(t, map[string][]byte{oldID: oldRaw, newID: newRaw}, []string{newID}); e != nil {
		t.Fatalf("valid retirement pair rejected: %v", e)
	}
	t.Run("missing successor", func(t *testing.T) {
		var retired, successor map[string]any
		decodeRetirementJSON(t, oldRaw, &retired)
		decodeRetirementJSON(t, newRaw, &successor)
		retired["deprecated_by"] = "no-such-rule"
		// Without the inverse link the missing-successor lookup is the only
		// defect, whatever order the parser visits the rule files in.
		delete(successor, "supersedes")
		rules := map[string][]byte{oldID: retirementJSON(t, retired), newID: retirementJSON(t, successor)}
		if e := parseRetirementArchive(t, rules, []string{newID}); e == nil || !strings.Contains(e.Error(), "no-such-rule") {
			t.Fatalf("missing successor accepted: %v", e)
		}
	})
	t.Run("asymmetric supersedes", func(t *testing.T) {
		var successor map[string]any
		decodeRetirementJSON(t, newRaw, &successor)
		delete(successor, "supersedes")
		raw := retirementJSON(t, successor)
		if e := parseRetirementArchive(t, map[string][]byte{oldID: oldRaw, newID: raw}, []string{newID}); e == nil || !strings.Contains(e.Error(), "mismatch") {
			t.Fatalf("asymmetric retirement accepted: %v", e)
		}
	})
	t.Run("chain", func(t *testing.T) {
		thirdRaw, ok := files["kev-cisco-webvpn-traversal.json"]
		if !ok {
			t.Fatal("missing third fixture rule")
		}
		var middle, last map[string]any
		decodeRetirementJSON(t, newRaw, &middle)
		decodeRetirementJSON(t, thirdRaw, &last)
		const thirdID = "kev-cisco-webvpn-traversal"
		middle["deprecated_by"] = thirdID
		middle["supersedes"] = []string{oldID}
		last["schema_version"] = 2
		last["supersedes"] = []string{newID}
		middleOut := retirementJSON(t, middle)
		lastOut := retirementJSON(t, last)
		rules := map[string][]byte{oldID: oldRaw, newID: middleOut, thirdID: lastOut}
		if e := parseRetirementArchive(t, rules, []string{thirdID}); e == nil || !strings.Contains(e.Error(), "chain") {
			t.Fatalf("retirement chain accepted: %v", e)
		}
	})
	t.Run("recommended names retired rule", func(t *testing.T) {
		if e := parseRetirementArchive(t, map[string][]byte{oldID: oldRaw, newID: newRaw}, []string{oldID}); e == nil || !strings.Contains(e.Error(), "retired") {
			t.Fatalf("retired recommended rule accepted: %v", e)
		}
	})
	t.Run("recommended names missing rule", func(t *testing.T) {
		if e := parseRetirementArchive(t, map[string][]byte{oldID: oldRaw, newID: newRaw}, []string{"no-such-rule"}); e == nil || !strings.Contains(e.Error(), "no-such-rule") {
			t.Fatalf("missing recommended rule accepted: %v", e)
		}
	})
	t.Run("schema 1 retirement metadata", func(t *testing.T) {
		var retired map[string]any
		decodeRetirementJSON(t, files[oldID+".json"], &retired)
		retired["deprecated_by"] = newID
		raw := retirementJSON(t, retired)
		if e := parseRetirementArchive(t, map[string][]byte{oldID: raw, newID: newRaw}, []string{oldID}); e == nil || !strings.Contains(e.Error(), "schema_version 2") {
			t.Fatalf("schema 1 retirement metadata accepted: %v", e)
		}
	})
	t.Run("schema 2 rule in a schema 3 descriptor", func(t *testing.T) {
		names, contents := []string{"rules/" + oldID + ".json", "rules/" + newID + ".json"}, [][]byte{oldRaw, newRaw}
		archive := testArchive(t, names, contents, false)
		sum := sha256.Sum256(archive)
		manifest := ruleManifest{SchemaVersion: 3, Name: "Old descriptor", Revision: 1, Package: &cataloguePackage{Path: "rules.zip", SHA256: hex.EncodeToString(sum[:]), RuleCount: 2, SizeBytes: int64(len(archive))}}
		if _, _, e := parseCataloguePackage(context.Background(), manifest, archive); e == nil || !strings.Contains(e.Error(), "schema-5") {
			t.Fatalf("schema 2 rule accepted in schema 3 descriptor: %v", e)
		}
	})
}

func TestSelectionDescriptorValidation(t *testing.T) {
	base := &url.URL{Scheme: "https", Host: "feed.test", Path: "/rules/"}
	valid := ruleManifest{
		SchemaVersion: 5,
		Name:          "Selection fixture",
		Revision:      1,
		Package:       &cataloguePackage{Path: "community-rules.zip", SHA256: strings.Repeat("a", 64), RuleCount: 1, SizeBytes: 64},
		Selection:     &releaseSelection{Recommended: []string{"rule-a"}, Rationale: "Reviewed."},
	}
	encode := func(m ruleManifest) []byte {
		raw, e := json.Marshal(m)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	if _, e := parseRuleManifest(encode(valid), base); e != nil {
		t.Fatalf("valid schema-5 descriptor rejected: %v", e)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*ruleManifest)
		want   string
	}{
		{"no selection", func(m *ruleManifest) { m.Selection = nil }, "selection"},
		{"empty recommended", func(m *ruleManifest) { m.Selection.Recommended = nil }, "1–100"},
		{"duplicate recommended", func(m *ruleManifest) { m.Selection.Recommended = []string{"rule-a", "rule-a"} }, "unique"},
		{"no rationale", func(m *ruleManifest) { m.Selection.Rationale = " " }, "rationale"},
		{"too many recommended", func(m *ruleManifest) {
			ids := make([]string, 101)
			for i := range ids {
				ids[i] = "rule-" + strings.Repeat("a", 1) + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+(i/676)%26))
			}
			m.Selection.Recommended = ids
		}, "1–100"},
		{"bad package path", func(m *ruleManifest) { m.Package.Path = "../rules.zip" }, "rule paths"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			change := valid
			sel := *valid.Selection
			change.Selection = &sel
			pkg := *valid.Package
			change.Package = &pkg
			tc.mutate(&change)
			if _, e := parseRuleManifest(encode(change), base); e == nil || !strings.Contains(e.Error(), tc.want) {
				t.Fatalf("descriptor accepted or wrong error: %v", e)
			}
		})
	}
	// Schema 3 must not carry a selection.
	withSelection := valid
	withSelection.SchemaVersion = 3
	if _, e := parseRuleManifest(encode(withSelection), base); e == nil || !strings.Contains(e.Error(), "version 3") {
		t.Fatalf("schema 3 selection accepted: %v", e)
	}
	if bytes.Contains(encode(valid), []byte(`"detections"`)) {
		t.Fatal("unexpected detections field in fixture")
	}
}

func TestRetirementSnapshotSubstitution(t *testing.T) {
	spec := policySpec{Community: &policyCommunity{Enabled: true, UpdateMode: "follow", Selection: "recommended", Rules: []policyRule{
		{RuleID: 1, Spec: RuleSpec{Name: "retired"}, Feed: &policyFeedRule{FeedID: 7, EntryID: "old", Revision: 1, Digest: "a"}},
		{RuleID: 2, Spec: RuleSpec{Name: "native"}},
	}}}
	successor := policyRule{RuleID: 9, Spec: RuleSpec{Name: "successor"}, Feed: &policyFeedRule{FeedID: 7, EntryID: "new", Revision: 2, Digest: "b"}}
	feed := officialFeedState{FeedID: 7, Rules: []policyRule{successor}, Successors: map[int64]policyRule{1: successor}}
	retired := applyCommunityFeed(&spec, feed)
	if len(retired) != 1 || retired[0].Old != "old" || retired[0].New != "new" {
		t.Fatalf("retirement not recorded: %+v", retired)
	}
	if len(spec.Community.Rules) != 2 || spec.Community.Rules[0].RuleID != 9 || spec.Community.Rules[0].Spec.Name != "successor" || spec.Community.Rules[1].RuleID != 2 {
		t.Fatalf("snapshot was not replaced in place: %+v", spec.Community.Rules)
	}
	// When the successor was already selected, the duplicate is dropped.
	both := policySpec{Community: &policyCommunity{Enabled: true, UpdateMode: "follow", Rules: []policyRule{
		{RuleID: 1, Feed: &policyFeedRule{FeedID: 7, EntryID: "old"}},
		successor,
	}}}
	if got := applyCommunityFeed(&both, feed); len(got) != 1 || len(both.Community.Rules) != 1 || both.Community.Rules[0].RuleID != 9 {
		t.Fatalf("duplicate successor kept: %+v", got)
	}
	// A recommended follower does not adopt a successor outside the curated
	// set, in its community list or in a legacy group.
	other := policyRule{RuleID: 3, Spec: RuleSpec{Name: "other"}, Feed: &policyFeedRule{FeedID: 7, EntryID: "other", Revision: 1, Digest: "c"}}
	narrow := officialFeedState{FeedID: 7, Rules: []policyRule{other}, Successors: map[int64]policyRule{1: successor}}
	outside := policySpec{Community: &policyCommunity{Enabled: true, UpdateMode: "follow", Selection: "recommended", Rules: []policyRule{
		{RuleID: 1, Spec: RuleSpec{Name: "retired"}, Feed: &policyFeedRule{FeedID: 7, EntryID: "old", Revision: 1, Digest: "a"}},
	}}, Groups: []policyGroup{{Name: "Legacy", Rules: []policyRule{
		{RuleID: 1, Feed: &policyFeedRule{FeedID: 7, EntryID: "old"}},
	}}}}
	if got := applyCommunityFeed(&outside, narrow); len(got) != 0 || len(outside.Community.Rules) != 1 || outside.Community.Rules[0].RuleID != 3 || len(outside.Groups[0].Rules) != 0 {
		t.Fatalf("successor outside the curated set adopted: retired=%+v rules=%+v group=%+v", got, outside.Community.Rules, outside.Groups[0].Rules)
	}
}
