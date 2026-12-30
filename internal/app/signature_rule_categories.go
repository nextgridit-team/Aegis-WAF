package app

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
)

// Rule categories (#873, item 7). A scoped exception may name a rule category
// instead of listing rule ids, so one path-and-parameter exception covers every
// rule in a category such as the CRS SQL injection family. Categories are the
// same labels the signature inventory exposes in each entry's "category".

const maxExceptionRuleCategories = 16

// signatureCategoryFilesMemoSize bounds the memo of rule categories derived
// from one signature set's files; the mapping is a pure function of the file
// contents.
const signatureCategoryFilesMemoSize = 8

// ruleCategoryIndex maps a normalized category key to the rule ids it carries
// and each rule id back to the categories that name it.
type ruleCategoryIndex struct {
	byCategory map[string][]int
	byRule     map[int][]string
	display    map[string]string
}

// signatureCategoryMemo holds the category indexes of the most recent distinct
// signature file sets.
type signatureCategoryMemo struct {
	mu      sync.Mutex
	entries map[[32]byte]*ruleCategoryIndex
}

var signatureCategoryCache = &signatureCategoryMemo{entries: map[[32]byte]*ruleCategoryIndex{}}

// normalizeRuleCategoryKey compares category spellings regardless of case,
// surrounding spaces and whether words are separated by spaces, hyphens or
// underscores.
func normalizeRuleCategoryKey(value string) string {
	fields := strings.FieldsFunc(strings.ToLower(strings.TrimSpace(value)), func(r rune) bool {
		return r == ' ' || r == '-' || r == '_' || r == '\t' || r == '\n' || r == '\r'
	})
	return strings.Join(fields, " ")
}

// ruleCategoryLabel names the category one signature file carries, matching
// the label the signature inventory reports for its rules.
func ruleCategoryLabel(name string) string {
	if strings.HasPrefix(name, detectionPackMount) {
		return "aegis detection pack"
	}
	if strings.HasPrefix(name, "@owasp_crs/") {
		return signatureCategory(name)
	}
	return ""
}

// signatureRuleCategoryIndex reads the rule categories a set's files carry.
func signatureRuleCategoryIndex(files signatureFS) *ruleCategoryIndex {
	key := signatureFilesKey(files)
	signatureCategoryCache.mu.Lock()
	if cached := signatureCategoryCache.entries[key]; cached != nil {
		signatureCategoryCache.mu.Unlock()
		return cached
	}
	signatureCategoryCache.mu.Unlock()
	index := buildRuleCategoryIndex(files)
	signatureCategoryCache.mu.Lock()
	if len(signatureCategoryCache.entries) >= signatureCategoryFilesMemoSize {
		signatureCategoryCache.entries = map[[32]byte]*ruleCategoryIndex{}
	}
	signatureCategoryCache.entries[key] = index
	signatureCategoryCache.mu.Unlock()
	return index
}

// buildRuleCategoryIndex scans every rule-bearing signature file once and
// records the category of each rule id it names.
func buildRuleCategoryIndex(files signatureFS) *ruleCategoryIndex {
	idsByCategory := map[string]map[int]bool{}
	display := map[string]string{}
	for name, data := range files {
		collectFileRuleCategories(name, data, idsByCategory, display)
	}
	index := &ruleCategoryIndex{byCategory: map[string][]int{}, byRule: map[int][]string{}, display: display}
	for key, set := range idsByCategory {
		if len(set) == 0 {
			continue
		}
		ids := make([]int, 0, len(set))
		for id := range set {
			ids = append(ids, id)
			index.byRule[id] = append(index.byRule[id], key)
		}
		sort.Ints(ids)
		index.byCategory[key] = ids
	}
	for id := range index.byRule {
		sort.Strings(index.byRule[id])
	}
	return index
}

// collectFileRuleCategories records one signature file's rule ids under its
// category label.
func collectFileRuleCategories(name string, data []byte, idsByCategory map[string]map[int]bool, display map[string]string) {
	if !strings.HasSuffix(name, ".conf") {
		return
	}
	label := ruleCategoryLabel(name)
	key := normalizeRuleCategoryKey(label)
	if key == "" {
		return
	}
	display[key] = label
	if idsByCategory[key] == nil {
		idsByCategory[key] = map[int]bool{}
	}
	for _, match := range signatureIDPattern.FindAllStringSubmatch(nonCommentSignatureText(data), -1) {
		id, e := strconv.Atoi(match[1])
		if e != nil || !exceptionRuleEligible(id) {
			continue
		}
		idsByCategory[key][id] = true
	}
}

// nonCommentSignatureText drops comment lines from one file, matching the
// text signatureIDs scans for rule ids.
func nonCommentSignatureText(data []byte) string {
	lines := []string{}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

// allowedCategoryLabels lists the categories a set carries in stable order.
func allowedCategoryLabels(index *ruleCategoryIndex) []string {
	out := make([]string, 0, len(index.byCategory))
	for key := range index.byCategory {
		out = append(out, index.display[key])
	}
	sort.Strings(out)
	return out
}

// signatureCategoryRefusal names the category a set does not carry, the field
// path and the categories the set does carry so a caller can correct it.
func signatureCategoryRefusal(set signatureSet, options managedSignatureOptions, field, category string) error {
	index := signatureRuleCategoryIndex(set.Files)
	message := fmt.Sprintf("scoped exception rule category is not in this set: category %q in %s is not in signature set %s", category, refusalExceptionLabel(field), set.ID)
	hint := "choose a category the set carries: " + strings.Join(allowedCategoryLabels(index), ", ")
	key := normalizeRuleCategoryKey(category)
	if key == "aegis detection pack" {
		if options.DetectionPack {
			hint = fmt.Sprintf("the detection pack is enabled but signature set %s carries no pack rules; install or refresh the detection pack, or remove the category", set.ID)
		} else {
			hint = "category \"aegis detection pack\" needs detection_pack on for this policy; enable spec.managed_signatures.detection_pack, or remove the category"
		}
	}
	return refused(message, refusalProblem{Code: codeNotInSet, Field: field, Received: category, Allowed: allowedCategoryLabels(index), Hint: hint})
}

// expandScopedExclusionCategories resolves every named category into the
// matching rule ids for this set, appending them to the exception's rule ids.
// The stored policy keeps only the category names; the compiled binding carries
// the resolved rule ids so the runtime removes them unchanged.
func expandScopedExclusionCategories(set signatureSet, options managedSignatureOptions) (managedSignatureOptions, error) {
	if !scopedExclusionsNameCategory(options.ScopedExclusions) {
		return options, nil
	}
	index := signatureRuleCategoryIndex(set.Files)
	out := options
	out.ScopedExclusions = append([]signatureException{}, options.ScopedExclusions...)
	for n := range out.ScopedExclusions {
		exception := &out.ScopedExclusions[n]
		if len(exception.RuleCategories) == 0 {
			continue
		}
		if e := resolveOneExceptionCategories(set, options, index, n, exception); e != nil {
			return options, e
		}
	}
	return out, nil
}

// resolveOneExceptionCategories appends the rule ids of one exception's named
// categories to its explicit ids.
func resolveOneExceptionCategories(set signatureSet, options managedSignatureOptions, index *ruleCategoryIndex, position int, exception *signatureException) error {
	ids := map[int]bool{}
	for _, id := range exception.RuleIDs {
		ids[id] = true
	}
	for j, category := range exception.RuleCategories {
		field := fmt.Sprintf("spec.managed_signatures.scoped_exclusions[%d].rule_categories[%d]", position, j)
		resolved, ok := index.byCategory[normalizeRuleCategoryKey(category)]
		if !ok {
			return signatureCategoryRefusal(set, options, field, category)
		}
		if len(exception.Parameters) > 0 && categoryCarriesResponseRules(resolved) {
			return refused("scoped exception rule category cannot use request parameters with response rules", refusalProblem{Code: codeInvalidValue, Field: field, Received: category, Hint: "drop parameters from this exception and scope it by path or client_cidrs, or name request-only rule ids"})
		}
		for _, id := range resolved {
			ids[id] = true
		}
	}
	merged := make([]int, 0, len(ids))
	for id := range ids {
		merged = append(merged, id)
	}
	sort.Ints(merged)
	exception.RuleIDs = merged
	return nil
}

// scopedExclusionsNameCategory reports whether any exception names a category.
func scopedExclusionsNameCategory(values []signatureException) bool {
	for _, exception := range values {
		if len(exception.RuleCategories) > 0 {
			return true
		}
	}
	return false
}

// categoryCarriesResponseRules reports whether any resolved rule id is in the
// response detection band, where request parameters have no meaning.
func categoryCarriesResponseRules(ids []int) bool {
	for _, id := range ids {
		if id >= 950000 && id <= 958999 {
			return true
		}
	}
	return false
}

// policyExceptionCategoryIndex loads the category index a saved policy's set
// (and enabled detection pack) carries for its scoped-exception warnings. An
// unavailable set yields a nil index so the save's own validation decides
// whether the configuration is acceptable.
func policyExceptionCategoryIndex(ctx context.Context, tx pgx.Tx, options managedSignatureOptions) *ruleCategoryIndex {
	if options.SetID == "" {
		return nil
	}
	set, e := readSignatureSet(ctx, tx, options.SetID)
	if e != nil {
		return nil
	}
	if options.DetectionPack {
		pack, packErr := loadDetectionPack(ctx, tx)
		if packErr == nil && len(pack.Files) > 0 {
			merged, mergeErr := mergedDetectionSet(set, pack)
			if mergeErr == nil {
				set = merged
			}
		}
	}
	return signatureRuleCategoryIndex(set.Files)
}

// exceptionRuleCategoryKeys returns the normalized category keys attached to
// one exception.
func exceptionRuleCategoryKeys(exception signatureException) []string {
	keys := make([]string, 0, len(exception.RuleCategories))
	for _, category := range exception.RuleCategories {
		if key := normalizeRuleCategoryKey(category); key != "" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

// exceptionRuleIDSet expands one exception's explicit ids and categories with
// the given index, so a caller counting or matching rules sees the same set the
// runtime removes.
func exceptionRuleIDSet(exception signatureException, index *ruleCategoryIndex) map[int]bool {
	out := map[int]bool{}
	for _, id := range exception.RuleIDs {
		out[id] = true
	}
	if index == nil {
		return out
	}
	for _, key := range exceptionRuleCategoryKeys(exception) {
		for _, id := range index.byCategory[key] {
			out[id] = true
		}
	}
	return out
}

// exceptionCarriesCategory reports whether one exception names a category
// matching this rule id under the index.
func exceptionCarriesCategory(exception signatureException, id int, index *ruleCategoryIndex) bool {
	if index == nil || len(exception.RuleCategories) == 0 {
		return false
	}
	ruleKeys := index.byRule[id]
	if len(ruleKeys) == 0 {
		return false
	}
	named := map[string]bool{}
	for _, key := range exceptionRuleCategoryKeys(exception) {
		named[key] = true
	}
	for _, key := range ruleKeys {
		if named[key] {
			return true
		}
	}
	return false
}
