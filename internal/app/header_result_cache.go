package app

import (
	"container/list"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// Repeated header values (issue #1242). Most visitors send the same few
// values for the headers the rule set reads (User-Agent, Accept,
// Accept-Encoding, Content-Type, ...), and the patterns of the rules that
// select one header value are among the longest in the set: the
// scanner-detection pattern for User-Agent alone costs about 100 microseconds
// on every page request. A rule's result for one header value is a pure
// function of that value: the rule's operator, the transformations it names
// and the value itself. This cache remembers, for each engine, which candidate
// rules evaluated a header value the engine has already seen and which of them
// matched it. A repeated value removes that header as a target of the rules
// the cached verdict observed without a match (RemoveRuleTargetByID), so only
// a matching rule, or one the verdict did not observe, evaluates the value
// again; the result is exactly the one a full evaluation produces.
//
// What keeps the reuse exact:
//
//   - Candidates are only rules that select one named header's value directly
//     (REQUEST_HEADERS:<name>) with @rx (the implicit rx included), in a
//     request phase, without a chain. A rule whose operator holds a macro, a
//     rule that counts, negates or patterns a header, a rule that reads the
//     header set or the header names, and a rule whose match changes the rule
//     flow are never candidates.
//   - A verdict lists the rules it observed, so a rule a matched flow rule
//     kept from running is unknown to the cache and still evaluates the value
//     on reuse. A skip, skipAfter or allow only counts for the candidate rules
//     its span covers; a ctl action only counts when it removes rules, removes
//     REQUEST_HEADERS as a target or switches the rule engine.
//   - A verdict is learned only from a pass that completed its inspection
//     under a policy applying no rule exclusions of its own.
//   - A header with more than one value is not cached, and neither are headers
//     whose values may carry a credential or a personal link (Authorization,
//     Cookie, Referer, ...). Only a SHA-256 digest of the value is kept, never
//     the value text.
//   - The cache holds a fixed number of entries per engine
//     (headerResultMaxEntries) and evicts the least recently used one, so an
//     attacker sending unique values only misses it and can never grow it
//     past its bound.
const (
	// headerResultMaxEntries bounds the entries one engine's cache holds.
	headerResultMaxEntries = 256
	// headerResultMaxValueBytes bounds a value the cache considers; a longer
	// value is evaluated in full every time.
	headerResultMaxValueBytes = 4 << 10
)

// headerRuleIndex describes the compiled rules whose result the repeated
// header value cache may skip. It is built once from the rule metadata a
// compiling engine reports and never changes after compile.
type headerRuleIndex struct {
	// byHeader maps a lower-case header name to the sorted ids of the
	// candidate rules that select that header's value.
	byHeader map[string][]int
	// candidates lists every candidate rule id, sorted.
	candidates []int
	// flow maps the id of a rule whose match changes which rules run to the
	// sorted ids of the candidate rules it can keep from running or remove.
	flow map[int][]int
}

// observedRule is one compiled rule or marker, in the order the engine
// compiled them.
type observedRule struct {
	id        int
	phase     types.RulePhase
	marker    string
	candidate bool
	// chain marks a chain starter. The engine reports the chain links only
	// after the parent is added, so the parent's own text cannot show a ctl
	// action a link carries: a matched chain parent is treated as able to
	// affect every candidate.
	chain   bool
	actions []actionEntry
}

// headerRuleCollector gathers a headerRuleIndex while an engine compiles: the
// rule observer calls observe for every top-level rule and marker the parser
// adds, in order.
type headerRuleCollector struct {
	byHeader map[string]map[int]bool
	order    []observedRule
}

func newHeaderRuleCollector() *headerRuleCollector {
	return &headerRuleCollector{byHeader: map[string]map[int]bool{}}
}

// observe records one compiled rule or marker and whether the rule is a
// candidate for the cache.
func (c *headerRuleCollector) observe(rule types.RuleMetadata) {
	if rule == nil {
		return
	}
	if marker := rule.SecMark(); marker != "" {
		c.order = append(c.order, observedRule{marker: marker})
		return
	}
	if rule.ID() == 0 {
		return
	}
	raw := strings.TrimSpace(rule.Raw())
	entry := observedRule{id: rule.ID(), phase: rule.Phase(), actions: rawRuleActions(raw)}
	entry.chain = actionListed(entry.actions, "chain")
	entry.candidate = !entry.chain && c.addCandidates(rule.ID(), entry.phase, raw, entry.actions)
	c.order = append(c.order, entry)
}

// addCandidates records the header names a candidate rule selects and reports
// whether the rule is a candidate. A rule whose match changes the rule flow is
// never one; candidates come only from the request phases and only select one
// named header's value with @rx, without a chain.
func (c *headerRuleCollector) addCandidates(id int, phase types.RulePhase, raw string, actions []actionEntry) bool {
	if headerRuleFlowActions(actions) || actionListed(actions, "chain") {
		return false
	}
	if phase != types.PhaseRequestHeaders && phase != types.PhaseRequestBody {
		return false
	}
	return c.recordCandidates(id, raw)
}

// recordCandidates records the header names a rule selects with @rx and
// reports whether the rule selects any.
func (c *headerRuleCollector) recordCandidates(id int, raw string) bool {
	targets, operator, _, ok := splitSecRule(raw)
	if !ok || !headerRuleOperator(operator) {
		return false
	}
	names, eligible := headerRuleTargets(targets)
	if !eligible || len(names) == 0 {
		return false
	}
	for _, name := range names {
		if c.byHeader[name] == nil {
			c.byHeader[name] = map[int]bool{}
		}
		c.byHeader[name][id] = true
	}
	return true
}

// rawRuleActions returns the actions of every rule line in a raw rule text, so
// a chain link's action counts as the parent's.
func rawRuleActions(raw string) []actionEntry {
	var actions []actionEntry
	for _, line := range strings.Split(raw, "\n") {
		actions = append(actions, secActionEntries(strings.TrimSpace(line))...)
	}
	return actions
}

// secActionEntries returns the actions of one raw SecRule or SecAction line.
func secActionEntries(line string) []actionEntry {
	if rest, ok := strings.CutPrefix(line, "SecAction"); ok {
		return actionEntries(stripActionQuotes(strings.TrimSpace(rest)))
	}
	_, _, actions, ok := splitSecRule(line)
	if !ok {
		return nil
	}
	return actionEntries(actions)
}

// actionEntry is one action of an action list: its lower-case name and the
// text after its colon.
type actionEntry struct {
	name  string
	value string
}

// index returns the collector's finished index. It is called once, after the
// engine compiled.
func (c *headerRuleCollector) index() *headerRuleIndex {
	candidates := c.candidateIDs()
	idx := &headerRuleIndex{byHeader: map[string][]int{}, candidates: candidates, flow: c.flowAffected(candidates)}
	for name, set := range c.byHeader {
		ids := make([]int, 0, len(set))
		for id := range set {
			ids = append(ids, id)
		}
		sort.Ints(ids)
		idx.byHeader[name] = ids
	}
	return idx
}

// headerKey returns the lower-case header name this engine has candidate rules
// for and their ids, matching name without allocating a lower-case copy. The
// index is empty for a header no rule selects.
func (idx *headerRuleIndex) headerKey(name string) (string, []int) {
	if idx == nil {
		return "", nil
	}
	for candidate, ids := range idx.byHeader {
		if strings.EqualFold(candidate, name) {
			return candidate, ids
		}
	}
	return "", nil
}

// headerSingleValued reports whether one header name carried exactly one value
// in this pass.
func headerSingleValued(headers []fedRequestHeader, name string) bool {
	seen := 0
	for _, header := range headers {
		if strings.EqualFold(header.name, name) {
			seen++
			if seen > 1 {
				return false
			}
		}
	}
	return seen == 1
}

// candidateIDs returns every candidate rule id, sorted.
func (c *headerRuleCollector) candidateIDs() []int {
	seen := map[int]bool{}
	for _, set := range c.byHeader {
		for id := range set {
			seen[id] = true
		}
	}
	ids := make([]int, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	return ids
}

// addAffected records that the rule with the given id can keep the given
// candidate rules from running.
func addAffected(affected map[int]map[int]bool, id int, ids []int) {
	if len(ids) == 0 {
		return
	}
	if affected[id] == nil {
		affected[id] = map[int]bool{}
	}
	for _, candidate := range ids {
		affected[id][candidate] = true
	}
}

// flowAffected maps each rule whose match can change which rules run to the
// candidate rules it can keep from running.
func (c *headerRuleCollector) flowAffected(candidates []int) map[int][]int {
	affected := map[int]map[int]bool{}
	for i, entry := range c.order {
		if entry.chain {
			addAffected(affected, entry.id, candidates)
		}
		for _, action := range entry.actions {
			addAffected(affected, entry.id, c.affectedByAction(i, entry.phase, action, candidates))
		}
	}
	out := make(map[int][]int, len(affected))
	for id, set := range affected {
		ids := make([]int, 0, len(set))
		for candidate := range set {
			ids = append(ids, candidate)
		}
		sort.Ints(ids)
		out[id] = ids
	}
	return out
}

// affectedByAction returns the candidate rules one action of the rule at
// order[i] can keep from running: every candidate for a ctl action over rules,
// and the candidates of the span a skip, skipAfter or allow covers.
func (c *headerRuleCollector) affectedByAction(i int, phase types.RulePhase, action actionEntry, candidates []int) []int {
	switch action.name {
	case "ctl":
		if ctlChangesHeaderRules(action.value) {
			return candidates
		}
	case "skip":
		count, ok := skipCount(action.value)
		if !ok {
			return candidates
		}
		return c.spanCandidates(i, phase, count, "")
	case "skipafter":
		marker := strings.Trim(action.value, "'\"")
		if marker == "" {
			return candidates
		}
		return c.spanCandidates(i, phase, -1, marker)
	case "allow":
		return c.candidatesAfter(i)
	}
	return nil
}

// skipCount reads a skip action's rule count. A skip with no value skips the
// next rule; a value that is not a count cannot be bounded.
func skipCount(value string) (int, bool) {
	if value == "" {
		return 1, true
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// spanCandidates returns the candidate ids a skip of count rules (count >= 0,
// no marker) or a skipAfter up to the named marker covers after order[i].
func (c *headerRuleCollector) spanCandidates(i int, phase types.RulePhase, count int, marker string) []int {
	var ids []int
	skipped := 0
	for j := i + 1; j < len(c.order); j++ {
		entry := c.order[j]
		if entry.marker != "" {
			if entry.marker == marker {
				return ids
			}
			continue
		}
		if marker == "" && skipped >= count {
			return ids
		}
		if entry.phase == 0 || entry.phase == phase {
			if entry.candidate {
				ids = append(ids, entry.id)
			}
			if marker == "" {
				skipped++
			}
		}
	}
	return ids
}

// candidatesAfter returns the candidate ids after order[i].
func (c *headerRuleCollector) candidatesAfter(i int) []int {
	var ids []int
	for j := i + 1; j < len(c.order); j++ {
		if c.order[j].candidate {
			ids = append(ids, c.order[j].id)
		}
	}
	return ids
}

// splitSecRule splits a raw SecRule line into its target list, operator text
// and action text. It reports false for a line that is not a SecRule.
func splitSecRule(raw string) (targets, operator, actions string, ok bool) {
	rest, found := strings.CutPrefix(strings.TrimSpace(raw), "SecRule")
	if !found || rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
		return "", "", "", false
	}
	rest = strings.TrimLeft(rest, " \t")
	end := strings.IndexAny(rest, " \t")
	if end < 0 {
		return "", "", "", false
	}
	targets, rest = rest[:end], strings.TrimLeft(rest[end:], " \t")
	operator, rest = secRuleOperator(rest)
	if operator == "" {
		return "", "", "", false
	}
	return targets, operator, stripActionQuotes(strings.TrimSpace(rest)), true
}

// secRuleOperator reads the operator text at the start of s, quoted or bare,
// and returns it with the remaining text.
func secRuleOperator(s string) (operator, rest string) {
	if s == "" || s[0] != '"' {
		end := strings.IndexAny(s, " \t")
		if end < 0 {
			return s, ""
		}
		return s[:end], strings.TrimLeft(s[end:], " \t")
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return s[1:i], strings.TrimSpace(s[i+1:])
		}
	}
	return s[1:], ""
}

// stripActionQuotes removes the quotes that wrap an action list.
func stripActionQuotes(actions string) string {
	if len(actions) >= 2 && actions[0] == '"' && actions[len(actions)-1] == '"' {
		return actions[1 : len(actions)-1]
	}
	return actions
}

// actionEntries returns the actions of an action list, splitting on the commas
// outside single quotes. A name is the text before its colon, so
// "ctl:ruleRemoveById=1" reads as name "ctl" and value "ruleRemoveById=1".
func actionEntries(actions string) []actionEntry {
	var entries []actionEntry
	quoted := false
	start := 0
	for i := 0; i <= len(actions); i++ {
		if i < len(actions) && actions[i] == '\'' {
			quoted = !quoted
		}
		if i < len(actions) && (actions[i] != ',' || quoted) {
			continue
		}
		token := strings.TrimSpace(actions[start:i])
		start = i + 1
		if token == "" {
			continue
		}
		name, value, _ := strings.Cut(token, ":")
		entries = append(entries, actionEntry{name: strings.ToLower(strings.TrimSpace(name)), value: strings.TrimSpace(value)})
	}
	return entries
}

// actionListed reports whether an action list carries the named action.
func actionListed(entries []actionEntry, name string) bool {
	for _, entry := range entries {
		if entry.name == name {
			return true
		}
	}
	return false
}

// headerRuleFlowActions reports whether an action list can change which rules
// run in a transaction: a skip, an allow, or a ctl action over rules.
func headerRuleFlowActions(entries []actionEntry) bool {
	for _, entry := range entries {
		switch entry.name {
		case "skip", "skipafter", "allow":
			return true
		case "ctl":
			if ctlChangesHeaderRules(entry.value) {
				return true
			}
		}
	}
	return false
}

// ctlChangesHeaderRules reports whether a ctl action can keep a candidate rule
// from evaluating its header target: a whole-rule removal, a rule engine
// switch, or a target removal that covers REQUEST_HEADERS. A target removal
// that names another collection (ctl:ruleRemoveTargetByTag=t;REQUEST_FILENAME,
// say) leaves every rule's header target in place.
func ctlChangesHeaderRules(value string) bool {
	action, rest, _ := strings.Cut(strings.ToLower(value), "=")
	switch action {
	case "ruleremovebyid", "ruleremovebytag", "ruleremovebymsg", "ruleremovebylabel", "ruleengine":
		return true
	case "ruleremovetargetbyid", "ruleremovetargetbytag", "ruleremovetargetbymsg", "ruleremovetargetbylabel":
		_, collection, ok := strings.Cut(rest, ";")
		if !ok {
			return true
		}
		name, _, _ := strings.Cut(strings.TrimSpace(collection), ":")
		return strings.TrimSpace(name) == "request_headers"
	}
	return false
}

// headerRuleTargets returns the lower-case header names whose values a target
// list selects directly. A target list that counts or negates a header, reads
// the header set or the header names, or selects a header by pattern is not
// eligible: it reports false.
func headerRuleTargets(targets string) ([]string, bool) {
	var names []string
	for _, part := range strings.Split(targets, "|") {
		if part == "" {
			return nil, false
		}
		if part[0] == '&' || part[0] == '!' {
			if strings.Contains(strings.ToUpper(part), "REQUEST_HEADERS") {
				return nil, false
			}
			continue
		}
		name, relevant, ok := headerTargetName(part)
		if !ok {
			return nil, false
		}
		if relevant {
			names = append(names, name)
		}
	}
	return names, true
}

// headerTargetName reads one target of a rule's target list. It returns the
// lower-case header name when the target selects one header's value, whether
// the target concerns request headers at all, and false when the target is a
// header selection the cache cannot judge.
func headerTargetName(part string) (name string, relevant, ok bool) {
	upper := strings.ToUpper(part)
	if !strings.HasPrefix(upper, "REQUEST_HEADERS") {
		return "", false, true
	}
	if upper == "REQUEST_HEADERS" || strings.HasPrefix(upper, "REQUEST_HEADERS_NAMES") {
		return "", false, false
	}
	return headerSelectorName(part)
}

// headerSelectorName reads the header name of a REQUEST_HEADERS:<name> target.
// A missing, patterned or regex selector names no single header the cache can
// judge, so it reports false.
func headerSelectorName(part string) (name string, relevant, ok bool) {
	rest := part[len("REQUEST_HEADERS"):]
	if rest == "" || rest[0] != ':' {
		return "", false, false
	}
	name = rest[1:]
	if name == "" || strings.ContainsAny(name, ":/") {
		return "", false, false
	}
	return strings.ToLower(name), true, true
}

// headerRuleOperator reports whether an operator reads its result from the
// value alone: @rx or the implicit rx (negated or not), with no macro in the
// expression.
func headerRuleOperator(operator string) bool {
	op := strings.TrimSpace(operator)
	if op == "" || strings.Contains(op, "%{") {
		return false
	}
	// A negated operator reads the same value on every transaction; the
	// verdict records a match only where the rule itself matched.
	op = strings.TrimPrefix(op, "!")
	if op[0] != '@' {
		return true
	}
	if end := strings.IndexAny(op, " \t"); end >= 0 {
		op = op[:end]
	}
	return op == "@rx"
}

// headerResultSecrets holds the header names whose values may carry a
// credential, a session token or a personal link (a Referer URL carries its
// query string), so their outcomes are never cached.
var headerResultSecrets = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true,
	"set-cookie": true, "referer": true, "sec-websocket-key": true,
	"sec-websocket-accept": true,
}

// headerResultSecretMarkers name header-name fragments that mark a value as
// possibly secret; a header whose name carries one is never cached.
var headerResultSecretMarkers = []string{"auth", "token", "secret", "session", "key", "csrf", "pass"}

// headerResultCacheable reports whether one single-valued header may be looked
// up in and stored in the repeated header value cache.
func headerResultCacheable(name, value string) bool {
	if headerResultSecrets[name] || len(value) > headerResultMaxValueBytes {
		return false
	}
	for _, marker := range headerResultSecretMarkers {
		if strings.Contains(name, marker) {
			return false
		}
	}
	return true
}

// headerValueKey identifies one header value by its name and a digest of the
// value, so the cache never keeps the value text itself.
type headerValueKey struct {
	name   string
	digest [sha256.Size]byte
}

// headerValueDigest hashes a header name and value with length prefixes, so
// the pairing is unambiguous for any input. The buffer is one allocation per
// call and never escapes.
func headerValueDigest(name, value string) [sha256.Size]byte {
	buf := make([]byte, 0, len(name)+len(value)+2*binary.MaxVarintLen64)
	buf = binary.AppendUvarint(buf, uint64(len(name)))
	buf = append(buf, name...)
	buf = binary.AppendUvarint(buf, uint64(len(value)))
	buf = append(buf, value...)
	return sha256.Sum256(buf)
}

// headerVerdict is what one cached evaluation knows about one header value:
// the candidate rules that evaluated it (every candidate a flow rule did not
// keep from running) and the ones that matched it.
type headerVerdict struct {
	observed []int
	matched  []int
}

// skips reports whether a candidate rule that did not match this cached value
// may skip its header target: the rule was observed and is not a match.
func (v headerVerdict) skips(id int) bool {
	return slices.Contains(v.observed, id) && !slices.Contains(v.matched, id)
}

// headerResultEntry is one cached verdict.
type headerResultEntry struct {
	key     headerValueKey
	verdict headerVerdict
}

// headerResultCache is one engine's remembered header value results. It is
// safe for concurrent use; entries are bounded and the least recently used one
// is evicted.
type headerResultCache struct {
	mu      sync.Mutex
	entries map[headerValueKey]*list.Element
	order   *list.List
	hits    atomic.Int64
	misses  atomic.Int64
}

func newHeaderResultCache() *headerResultCache {
	return &headerResultCache{entries: map[headerValueKey]*list.Element{}, order: list.New()}
}

// lookup returns the verdict a previous pass recorded for this header value,
// and whether the value was cached at all.
func (c *headerResultCache) lookup(name, value string) (headerVerdict, bool) {
	if c == nil {
		return headerVerdict{}, false
	}
	key := headerValueKey{name: name, digest: headerValueDigest(name, value)}
	c.mu.Lock()
	element := c.entries[key]
	if element == nil {
		c.mu.Unlock()
		c.misses.Add(1)
		return headerVerdict{}, false
	}
	c.order.MoveToFront(element)
	// The verdict is copied while the lock is held: a later store for the
	// same value replaces it in place.
	entry, ok := element.Value.(*headerResultEntry)
	var verdict headerVerdict
	if ok {
		verdict = entry.verdict
	}
	c.mu.Unlock()
	c.hits.Add(1)
	return verdict, ok
}

// store records the verdict for one header value, replacing an earlier one for
// the same value and evicting the least recently used entry when the cache is
// full. It takes ownership of the verdict's slices.
func (c *headerResultCache) store(name, value string, verdict headerVerdict) {
	if c == nil {
		return
	}
	key := headerValueKey{name: name, digest: headerValueDigest(name, value)}
	c.mu.Lock()
	defer c.mu.Unlock()
	if element := c.entries[key]; element != nil {
		if entry, ok := element.Value.(*headerResultEntry); ok {
			entry.verdict = verdict
		}
		c.order.MoveToFront(element)
		return
	}
	c.entries[key] = c.order.PushFront(&headerResultEntry{key: key, verdict: verdict})
	for c.order.Len() > headerResultMaxEntries {
		oldest := c.order.Back()
		if oldest == nil {
			return
		}
		c.order.Remove(oldest)
		if entry, ok := oldest.Value.(*headerResultEntry); ok {
			delete(c.entries, entry.key)
		}
	}
}

// size returns the number of cached entries.
func (c *headerResultCache) size() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// has reports whether one header value is cached, without changing the
// recency order or the hit counters.
func (c *headerResultCache) has(name, value string) bool {
	if c == nil {
		return false
	}
	key := headerValueKey{name: name, digest: headerValueDigest(name, value)}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entries[key] != nil
}

// applyHeaderResultCache removes, for every single-valued header whose value
// this engine has already evaluated, the header target of the candidate rules
// the cached verdict observed without a match. A rule that matched the value
// still evaluates it, and so does a rule the verdict did not observe, so every
// match, score and confirmation is reproduced.
func (d *managedInspection) applyHeaderResultCache(tx types.Transaction) {
	idx, cache := d.runtime.HeaderRules, d.runtime.HeaderResults
	if !headerCacheReady(idx, cache, len(d.fedHeaders)) {
		return
	}
	state, ok := tx.(txManagedTuning)
	if !ok {
		return
	}
	for _, header := range d.fedHeaders {
		name, candidates, selected := headerCacheTarget(idx, d.fedHeaders, header)
		if !selected {
			continue
		}
		verdict, cached := cache.lookup(name, header.value)
		if !cached {
			continue
		}
		skipUnmatchedHeaderTargets(state, name, candidates, verdict)
	}
}

// headerCacheReady reports whether an engine carries a usable header rule
// index and cache and this pass fed it any header.
func headerCacheReady(idx *headerRuleIndex, cache *headerResultCache, fed int) bool {
	return idx != nil && cache != nil && fed > 0 && len(idx.byHeader) > 0
}

// headerCacheTarget returns the lower-case name and candidate rules of a header
// of this pass that may be looked up in and stored in the cache: the header
// carried one value, candidate rules select it, and its value may be cached.
func headerCacheTarget(idx *headerRuleIndex, headers []fedRequestHeader, header fedRequestHeader) (string, []int, bool) {
	name, candidates := idx.headerKey(header.name)
	if len(candidates) == 0 || !headerSingleValued(headers, name) || !headerResultCacheable(name, header.value) {
		return "", nil, false
	}
	return name, candidates, true
}

// skipUnmatchedHeaderTargets removes the named header as a target of every
// candidate rule the cached verdict observed without a match.
func skipUnmatchedHeaderTargets(state txManagedTuning, name string, candidates []int, verdict headerVerdict) {
	for _, id := range candidates {
		if verdict.skips(id) {
			state.RemoveRuleTargetByID(id, variables.RequestHeaders, name, nil)
		}
	}
}

// recordHeaderResults stores a verdict for the value of each single-valued
// cacheable header of this pass: which candidate rules evaluated the value and
// which matched it. A candidate a matched flow rule kept from running is left
// out of the verdict, so its result is never assumed. A pass with rule
// exclusions of its own or a pass whose inspection did not complete teaches
// the cache nothing.
func (d *managedInspection) recordHeaderResults() {
	idx, cache := d.runtime.HeaderRules, d.runtime.HeaderResults
	if !headerCacheReady(idx, cache, len(d.fedHeaders)) {
		return
	}
	if !d.headerVerdictsLearned() {
		return
	}
	matched, unobserved := headerMatchedByRule(d.transaction, idx.flow)
	for _, header := range d.fedHeaders {
		name, candidates, selected := headerCacheTarget(idx, d.fedHeaders, header)
		if !selected {
			continue
		}
		if verdict, ok := headerVerdictFor(candidates, name, matched, unobserved); ok {
			cache.store(name, header.value, verdict)
		}
	}
}

// headerVerdictsLearned reports whether this pass may teach the cache: its
// inspection completed and its policy applied no rule exclusions of its own,
// so every candidate rule ran.
func (d *managedInspection) headerVerdictsLearned() bool {
	if len(d.options.Exclusions) > 0 || len(d.options.ScopedExclusions) > 0 {
		return false
	}
	return d.result.Inspection == "complete"
}

// headerVerdictFor builds the verdict for one header value from the rules that
// matched the header and the candidates a flow rule kept from running. It
// reports false when no candidate was observed.
func headerVerdictFor(candidates []int, name string, matched map[int]map[string]bool, unobserved map[int]bool) (headerVerdict, bool) {
	verdict := headerVerdict{observed: make([]int, 0, len(candidates))}
	for _, id := range candidates {
		if unobserved[id] {
			continue
		}
		verdict.observed = append(verdict.observed, id)
		if matched[id][name] {
			verdict.matched = append(verdict.matched, id)
		}
	}
	return verdict, len(verdict.observed) > 0
}

// headerMatchedByRule returns, per rule id, the lower-case header names it
// matched through REQUEST_HEADERS, and the candidate rules a matched flow rule
// kept from running or removed in this transaction.
func headerMatchedByRule(tx types.Transaction, flow map[int][]int) (map[int]map[string]bool, map[int]bool) {
	var matched map[int]map[string]bool
	var unobserved map[int]bool
	for _, ruleMatch := range tx.MatchedRules() {
		id := ruleMatch.Rule().ID()
		if affected, ok := flow[id]; ok {
			if unobserved == nil {
				unobserved = map[int]bool{}
			}
			for _, candidate := range affected {
				unobserved[candidate] = true
			}
		}
		for _, data := range ruleMatch.MatchedDatas() {
			if data.Variable() != variables.RequestHeaders {
				continue
			}
			if matched == nil {
				matched = map[int]map[string]bool{}
			}
			if matched[id] == nil {
				matched[id] = map[string]bool{}
			}
			matched[id][strings.ToLower(data.Key())] = true
		}
	}
	return matched, unobserved
}
