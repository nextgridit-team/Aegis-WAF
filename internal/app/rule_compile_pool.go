package app

import (
	"encoding/json"
	"errors"
)

// errAssignedRuleCapacity reports a configuration whose distinct assigned
// rules exceed the workspace ceiling. The snapshot loader surfaces the text
// in "stored policy rule capacity exceeded"; a policy save turns it into the
// 409 refusal naming the limit.
var errAssignedRuleCapacity = errors.New("stored policy rule capacity exceeded")

// ruleCompilePool compiles each distinct rule snapshot once for one
// configuration build or recovery-cache restore. Every application, policy
// and group assigning the same snapshot shares the compiled conditions; the
// application, policy, action and group live on each compiledRule entry.
type ruleCompilePool struct {
	bodies map[string]*compiledRuleBody
}

func newRuleCompilePool() *ruleCompilePool {
	return &ruleCompilePool{bodies: map[string]*compiledRuleBody{}}
}

// compiledRuleCount reports how many distinct rules the pool compiled.
func (p *ruleCompilePool) compiledRuleCount() int { return len(p.bodies) }

// intern returns the shared compiled body for spec, compiling the snapshot
// the first time it is assigned. The action is validated for every caller
// but is not part of the shared body: it is kept on the per-application
// entry, so two entries with the same snapshot and different actions share
// one compiled body.
func (p *ruleCompilePool) intern(spec RuleSpec, action string) (*compiledRuleBody, error) {
	if e := validateRuleAction(action); e != nil {
		return nil, e
	}
	key, e := ruleCompileKey(spec)
	if e != nil {
		return nil, e
	}
	if body, ok := p.bodies[key]; ok {
		return body, nil
	}
	canonical := spec
	canonical.Scope.SiteID = 1
	canonical.Action = "block"
	compiled, e := compileRule(canonical)
	if e != nil {
		return nil, e
	}
	body := compiled.compiledRuleBody
	// The per-application entry carries the action and application, never the
	// shared body; clearing the placeholder keeps a stale read visible.
	body.Spec.Action = ""
	body.Spec.Scope.SiteID = 0
	p.bodies[key] = body
	return body, nil
}

// ruleCompileKey identifies one distinct compiled rule snapshot: the spec
// with its scope application and action cleared. Those two fields vary per
// assignment and live on the compiledRule entry, not on the shared body.
func ruleCompileKey(spec RuleSpec) (string, error) {
	canonical := spec
	canonical.Scope.SiteID = 1
	canonical.Action = ""
	raw, e := json.Marshal(canonical)
	if e != nil {
		return "", e
	}
	return string(raw), nil
}

// assignedRuleCapacity counts distinct rule snapshots assigned across the
// workspace — the resource the compile pool actually holds once per snapshot
// — instead of counting one instance per application. Applications sharing a
// policy share its compiled rules, so they cost one distinct rule each.
type assignedRuleCapacity struct {
	limit int
	seen  map[string]bool
}

func newAssignedRuleCapacity(limit int) *assignedRuleCapacity {
	return &assignedRuleCapacity{limit: limit, seen: map[string]bool{}}
}

// add records a rule snapshot and reports errAssignedRuleCapacity when a new
// distinct snapshot would push the workspace past the limit.
func (c *assignedRuleCapacity) add(spec RuleSpec) error {
	key, e := ruleCompileKey(spec)
	if e != nil {
		return e
	}
	if c.seen[key] {
		return nil
	}
	if len(c.seen) >= c.limit {
		return errAssignedRuleCapacity
	}
	c.seen[key] = true
	return nil
}

// count reports the distinct rule snapshots counted so far.
func (c *assignedRuleCapacity) count() int { return len(c.seen) }

// compilePool returns the snapshot's build pool, creating it for snapshots
// assembled directly (tests, literals) without a build.
func (s *snapshot) compilePool() *ruleCompilePool {
	if s.rulePool == nil {
		s.rulePool = newRuleCompilePool()
	}
	return s.rulePool
}
