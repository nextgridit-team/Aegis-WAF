package app

import (
	"context"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestAgentSkillPermissionsMatchCatalog is the #608 drift guard. The bundled
// agent skill documents permissions, and this test compares every tool and
// management route the skill names with the live MCP registration and the
// operation catalog so the bundled documentation cannot drift from the code
// again. It checks five things:
//
//  1. every tool the server registers is named in the skill,
//  2. every tool-shaped name the skill uses is actually registered,
//  3. every route, path and JSON example the skill names exists in the
//     management operation catalog,
//  4. the permissions reference table lists exactly the tools each scope
//     unlocks, and
//  5. the prose permission claims ("`ROUTE` (Scope)", "needs Scope", "with
//     Scope permission") match the scopes the tools are registered under and
//     the routes are catalogued with.
//
// Tool and route names are located with patterns that do not depend on
// backtick pairing, because the fenced code blocks in the skill otherwise
// desynchronize a naive "`...`" scan.
func TestAgentSkillPermissionsMatchCatalog(t *testing.T) {
	// Ground truth: the scope each convenience tool is registered under, the
	// full registered tool set, and the management operation catalog.
	toolScope := map[string]string{}
	for _, tool := range (&App{}).agentTools() {
		toolScope[tool.name] = tool.scope
	}
	// The proposal tools are registered by addAgentProposals under the propose
	// scope rather than through agentTools.
	for _, name := range []string{"propose_change", "list_proposals"} {
		toolScope[name] = "propose"
	}
	registered := agentSkillRegisteredTools(t)
	catalog := agentOperationCatalog()
	catalogPaths := map[string]bool{}
	for pattern := range catalog {
		_, path, _ := strings.Cut(pattern, " ")
		catalogPaths[path] = true
	}

	files, e := agentSkillFiles()
	if e != nil {
		t.Fatal(e)
	}
	byPath := map[string]string{}
	var all strings.Builder
	for _, f := range files {
		byPath[f.Path] = f.Content
		all.WriteString(f.Content)
		all.WriteString("\n")
	}
	skill := all.String()
	permissions, ok := byPath["aegis-waf/references/permissions.md"]
	if !ok {
		t.Fatal("bundled skill is missing references/permissions.md")
	}

	t.Run("registered tools are documented", func(t *testing.T) {
		for tool := range registered {
			if !strings.Contains(skill, "`"+tool+"`") {
				t.Errorf("registered tool %q is not named anywhere in the agent skill", tool)
			}
		}
	})

	t.Run("named tools are registered", func(t *testing.T) {
		for _, name := range skillToolMentionRe.FindAllString(skill, -1) {
			if !registered[name] {
				t.Errorf("skill names tool %q but the MCP server does not register it", name)
			}
		}
	})

	t.Run("named routes are catalogued", func(t *testing.T) {
		for _, m := range skillMethodRouteRe.FindAllStringSubmatch(skill, -1) {
			pattern := m[1] + " " + m[2]
			if _, ok := catalog[pattern]; !ok {
				t.Errorf("skill names route %q which is not in the management operation catalog", pattern)
			}
		}
		for _, path := range skillAPIPathRe.FindAllString(skill, -1) {
			// The skill writes `/api/...` as a path placeholder, not a route.
			if !catalogPaths[path] && !strings.HasSuffix(path, "...") {
				t.Errorf("skill names path %q which is not in the management operation catalog", path)
			}
		}
		for _, m := range skillJSONRouteRe.FindAllStringSubmatch(skill, -1) {
			pattern := m[1] + " " + m[2]
			if _, ok := catalog[pattern]; !ok {
				t.Errorf("skill example %q is not in the management operation catalog", pattern)
			}
		}
	})

	t.Run("permission table matches registration", func(t *testing.T) {
		table := skillParsePermissionTable(t, permissions)
		expected := map[string]map[string]bool{}
		for _, scope := range []string{"read", "evidence", "draft", "propose", "enforce", "configuration", "certificates", "agent_admin"} {
			expected[scope] = map[string]bool{}
		}
		for name, scope := range toolScope {
			expected[scope][name] = true
		}
		if len(table) != len(expected) {
			t.Errorf("permission table has %d scope rows, expected %d", len(table), len(expected))
		}
		for scope, claimed := range table {
			missing, extra := skillSetDiff(claimed, expected[scope])
			if len(missing) > 0 || len(extra) > 0 {
				t.Errorf("permission table %q row: missing tools %v, tools that belong to another scope %v", scope, missing, extra)
			}
		}
		for scope := range expected {
			if _, ok := table[scope]; !ok {
				t.Errorf("permission table is missing the %q row", scope)
			}
		}
	})

	t.Run("prose permission claims match", func(t *testing.T) {
		for path, content := range byPath {
			for _, claim := range skillFileClaims(content, path, registered) {
				switch claim.kind {
				case "tool":
					if got := toolScope[claim.ref]; got != claim.scope {
						t.Errorf("%s: skill claims tool %q requires the %q scope but it is registered under %q", claim.where, claim.ref, claim.scope, got)
					}
				case "route":
					if got := catalog[claim.ref]; got != claim.scope {
						t.Errorf("%s: skill claims route %q requires the %q scope but the catalog uses %q", claim.where, claim.ref, claim.scope, got)
					}
				}
			}
		}
	})
}

// agentSkillRegisteredTools lists every tool the MCP server exposes to a key
// holding all scopes. Registration does not touch the database, so an empty
// App and the in-memory transport are enough.
func agentSkillRegisteredTools(t *testing.T) map[string]bool {
	t.Helper()
	principal := agentPrincipal{Scopes: []string{"read", "evidence", "draft", "propose", "enforce", "configuration", "certificates", "agent_admin"}}
	server := (&App{}).agentServer(principal, http.NewServeMux())
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	session, e := server.Connect(ctx, serverTransport, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { session.Close() })
	client := mcp.NewClient(&mcp.Implementation{Name: "skill-drift-test", Version: "1"}, nil)
	connected, e := client.Connect(ctx, clientTransport, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { connected.Close() })
	list, e := connected.ListTools(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	out := map[string]bool{}
	for _, tool := range list.Tools {
		out[tool.Name] = true
	}
	return out
}

var (
	skillBacktickRe    = regexp.MustCompile("`([^`]+)`")
	skillToolMentionRe = regexp.MustCompile(`\b(get|list|propose|activate|disable|save|replay|simulate|management)_[a-z0-9_]+`)
	skillParenRe       = regexp.MustCompile("`([^`]+)` \\((Read|Evidence|Draft|Propose|Enforce|Configuration|Certificates|Agent administration)\\)")
	skillNeedRe        = regexp.MustCompile("`([^`]+)` (?:needs|requires) (?:the )?(Read|Evidence|Draft|Propose|Enforce|Configuration|Certificates|Agent administration)\\b")
	skillWithRe        = regexp.MustCompile("[Ww]ith (?:authorized )?(Read|Evidence|Draft|Propose|Enforce|Configuration|Certificates|Agent administration) permission")
	skillSentenceRe    = regexp.MustCompile(`\.\s+`)
	skillMethodRouteRe = regexp.MustCompile("\\b(GET|POST|PUT|DELETE) (/api/[^\\s`?]+)")
	skillAPIPathRe     = regexp.MustCompile("/api/[A-Za-z0-9/_{}.-]+")
	skillJSONRouteRe   = regexp.MustCompile("\"method\":\"(GET|POST|PUT|DELETE)\",\"path\":\"(/api/[^\"?]+)")
	skillRouteShape    = regexp.MustCompile("^(GET|POST|PUT|DELETE) (/api/[^?]+)")
	skillTableSepRe    = regexp.MustCompile("^:?-+:?$")
	skillTableNoteRe   = regexp.MustCompile(`\s*\([^)]*\)`)
)

type skillClaim struct {
	ref   string
	kind  string // "tool" or "route"
	scope string
	where string
}

func skillScopeID(word string) string {
	switch word {
	case "Read":
		return "read"
	case "Evidence":
		return "evidence"
	case "Draft":
		return "draft"
	case "Propose":
		return "propose"
	case "Enforce":
		return "enforce"
	case "Configuration":
		return "configuration"
	case "Certificates":
		return "certificates"
	case "Agent administration":
		return "agent_admin"
	}
	return ""
}

// skillClassifyRef reports whether a backtick token names a registered tool or
// a management route, and normalizes it to its catalog form.
func skillClassifyRef(token string, registered map[string]bool) (ref, kind string, ok bool) {
	if registered[token] {
		return token, "tool", true
	}
	if m := skillRouteShape.FindStringSubmatch(token); m != nil {
		return m[1] + " " + m[2], "route", true
	}
	return "", "", false
}

// skillFileClaims extracts the permission claims a skill file makes: the
// "`ROUTE` (Scope)" and "`TOOL` needs Scope" forms anywhere, plus every tool
// or route named in a sentence that says "with <scope> permission".
func skillFileClaims(content, path string, registered map[string]bool) []skillClaim {
	claims := []skillClaim{}
	add := func(token, scopeWord string) {
		scope := skillScopeID(scopeWord)
		if scope == "" {
			return
		}
		ref, kind, ok := skillClassifyRef(token, registered)
		if !ok {
			return
		}
		claims = append(claims, skillClaim{ref: ref, kind: kind, scope: scope, where: path})
	}
	for _, m := range skillParenRe.FindAllStringSubmatch(content, -1) {
		add(m[1], m[2])
	}
	for _, m := range skillNeedRe.FindAllStringSubmatch(content, -1) {
		add(m[1], m[2])
	}
	for _, fragment := range skillSentenceRe.Split(content, -1) {
		with := skillWithRe.FindStringSubmatch(fragment)
		if with == nil {
			continue
		}
		for _, m := range skillBacktickRe.FindAllStringSubmatch(fragment, -1) {
			add(m[1], with[1])
		}
	}
	return claims
}

// skillParsePermissionTable reads the scope/tools table from the permissions
// reference and returns the tools claimed for each scope.
func skillParsePermissionTable(t *testing.T, content string) map[string]map[string]bool {
	t.Helper()
	var rows [][]string
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "|") {
			if len(rows) > 0 {
				break
			}
			continue
		}
		cells := strings.Split(trimmed, "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		rows = append(rows, cells)
	}
	if len(rows) < 2 {
		t.Fatal("permissions reference has no scope/tools table")
	}
	scopeCol, toolsCol := -1, -1
	for i, cell := range rows[0] {
		if cell == "Scope" {
			scopeCol = i
		}
		if cell == "Tools" {
			toolsCol = i
		}
	}
	if scopeCol < 0 || toolsCol < 0 {
		t.Fatal("permissions table header has no Scope and Tools columns")
	}
	table := map[string]map[string]bool{}
	for _, row := range rows[1:] {
		if scopeCol >= len(row) || toolsCol >= len(row) {
			continue
		}
		label := row[scopeCol]
		if label == "" || skillTableSepRe.MatchString(label) {
			continue
		}
		scope := skillScopeID(skillTableNoteRe.ReplaceAllString(label, ""))
		if scope == "" {
			t.Fatalf("permissions table has unknown scope label %q", label)
		}
		tools := map[string]bool{}
		for _, m := range skillBacktickRe.FindAllStringSubmatch(row[toolsCol], -1) {
			tools[m[1]] = true
		}
		table[scope] = tools
	}
	return table
}

func skillSetDiff(got, want map[string]bool) (missing, extra []string) {
	for name := range want {
		if !got[name] {
			missing = append(missing, name)
		}
	}
	for name := range got {
		if !want[name] {
			extra = append(extra, name)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	return missing, extra
}
