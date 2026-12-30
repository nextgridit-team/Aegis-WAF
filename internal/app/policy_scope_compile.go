package app

// scopeRuleCompile carries the per-application inputs of one scope's rule
// entries. Each entry points at a compiled body shared through the build pool.
type scopeRuleCompile struct {
	binding *compiledPolicyBinding
	scope   *policyScope
	pool    *ruleCompilePool
	site    int64
	seen    map[int64]bool
}

func (c *scopeRuleCompile) appendMember(member scopeMember) error {
	if member.Spec.Mode == "off" {
		return nil
	}
	if c.seen == nil {
		c.seen = map[int64]bool{}
	}
	for _, group := range effectivePolicyGroups(member.Spec) {
		for _, rule := range group.Rules {
			if c.seen[rule.RuleID] {
				continue
			}
			c.seen[rule.RuleID] = true
			if e := c.appendRule(member, group, rule); e != nil {
				return e
			}
		}
	}
	return nil
}

func (c *scopeRuleCompile) appendRule(member scopeMember, group policyGroup, rule policyRule) error {
	action := effectivePolicyRuleActionForSite(member.Spec, rule, c.scope.Technologies)
	// A deception action that lost its settings — the rule was edited after
	// the policy was saved — degrades to a plain block rather than failing
	// the snapshot: the client still never reaches the real upstream.
	if deceptionAction(action) && !c.binding.deceptionReadyFor(action) {
		action = "block"
	}
	body, e := c.pool.intern(rule.Spec, action)
	if e != nil {
		return e
	}
	c.binding.Rules = append(c.binding.Rules, compiledRule{compiledRuleBody: body, ID: rule.RuleID, SiteID: c.site, PolicyID: member.ID, PolicyRevision: member.Revision, GroupName: group.Name, GroupPrefix: group.PathPrefix, GroupMethods: group.Methods, Action: action})
	return nil
}
