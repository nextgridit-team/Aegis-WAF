package app

import (
	"io"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// routePathPatterns are route path regular expressions an API gateway, proxy
// or redirect setting holds.
var routePathPatterns = []string{
	`^/v[12]/orders(/.*)?$`,
	`^/api/v[0-9]+/users(/.*)?$`,
	`^/v[12]/items/?.*$`,
	`^/v[1-3]/carts(/.*)?$`,
	`^/v[12]/orders`,
	`/v[12]/orders(/.*)?`,
	`^/files/[a-z0-9._-]+$`,
	`^/blog/([0-9]+)/(.*)$`,
	`^/api/v[0-9]+/items(?:/.*)?$`,
	`^/(v[12])/(orders|carts)$`,
	`^/api/[^/]+/users/[0-9]{1,4}$`,
	`^/docs/[a-z0-9._~:@-]+$`,
	`^/static/v[0-9]*/app.js$`,
	`^/api/v1/users/.*?$`,
}

func TestRoutePathPatterns(t *testing.T) {
	t.Parallel()
	for _, value := range routePathPatterns {
		if !onlyRoutePathPatterns([]string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	if !onlyRoutePathPatterns([]string{"orders", routePathPatterns[0]}) || onlyRoutePathPatterns(nil) || onlyRoutePathPatterns([]string{"orders"}) {
		t.Error("wrong verdict on several values, on none, or without a pattern")
	}
	half := `^/v[12]/` + strings.Repeat("a/", routePatternMaxBytes/4) + "orders$"
	if !onlyRoutePathPatterns([]string{half}) || onlyRoutePathPatterns([]string{half, half, half}) {
		t.Error("the size is not bounded over all values")
	}
	long := `^/v[12]/` + strings.Repeat("a/", routePatternMaxBytes/2) + "orders$"
	if onlyRoutePathPatterns([]string{long}) {
		t.Error("an over-limit value was confirmed")
	}
}

func TestRoutePathPatternAttacks(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"LDAP filter":       `(&(objectClass=person)(uid=*))`,
		"LDAP alternative":  `(|(uid=*)(cn=*))`,
		"LDAP item":         `(uid=*)`,
		"LDAP negation":     `(!(uid=*))`,
		"shell output":      `>(id)`,
		"shell input":       `<(id)`,
		"shell command":     `$(id)`,
		"shell variable":    `${name}`,
		"shell bracket":     `$[1]`,
		"open class":        `/v[`,
		"anchored open":     `^/v[`,
		"bare class path":   `/v[12]`,
		"one segment":       `^/v[12]$`,
		"command behind":    `^/v[12]/orders$(id)`,
		"semicolon":         `^/v[12]/orders;id$`,
		"double quote":      `^/v[12]/orders"id"$`,
		"single quote":      `^/v[12]/orders'id$`,
		"backtick":          "^/v[12]/orders`id`$",
		"backslash class":   `^/v[12]/orders\d+$`,
		"backslash dot":     `^/v[12]/orders\.$`,
		"comment hash":      `^/v[12]/orders#id`,
		"comment open":      `^/v[12]/orders/*id`,
		"comment slashes":   `^/v[12]//orders$`,
		"comment dashes":    `^/v[12]/orders--id`,
		"encoded sign":      `^/v[12]/orders%29`,
		"text in front":     `see ^/v[12]/orders$`,
		"text behind":       `^/v[12]/orders$ and more`,
		"line feed":         "^/v[12]/orders\n",
		"carriage return":   "^/v[12]/orders\r",
		"space":             `^/v[12]/orders $`,
		"tab":               "^/v[12]/orders\t",
		"NUL":               "^/v[12]/orders\x00",
		"invalid UTF-8":     "^/v[12]/orders\xff",
		"unclosed group":    `^/v[12]/orders(/.*`,
		"extra close":       `^/v[12]/orders(/.*))$`,
		"empty class":       `^/v[12]/orders[]$`,
		"negated empty":     `^/v[12]/orders[^]$`,
		"unclosed class":    `^/v[12]/orders/[a-z`,
		"empty alternative": `^/v[12]/orders(|a)$`,
		"open alternative":  `^/v[12]/orders(a|)$`,
		"empty group":       `^/v[12]/orders()$`,
		"empty noncapture":  `^/v[12]/orders(?:)$`,
		"lookahead":         `^/v[12]/orders(?=a)$`,
		"no leading slash":  `v[12]/orders$`,
		"double caret":      `^^/v[12]/orders$`,
		"caret inside":      `^/v[12]^/orders$`,
		"dollar inside":     `^/v[12]$/orders$`,
		"non numeric count": `^/v[12]/orders{a,b}$`,
		"ampersand":         `^/v[12]/orders&`,
		"equals":            `^/v[12]/orders=1`,
		"bang":              `^/v[12]/orders!`,
		"vertical bar":      `^/v[12]/orders|/x$`,
		"too deep":          `^/v[12]/` + strings.Repeat("(", routePatternMaxDepth+1) + "a" + strings.Repeat(")", routePatternMaxDepth+1),
	} {
		if onlyRoutePathPatterns([]string{value}) {
			t.Errorf("%s: confirmed %.90q", name, value)
		}
		if onlyRoutePathPatterns([]string{routePathPatterns[0], value}) || onlyRoutePathPatterns([]string{value, routePathPatterns[0]}) {
			t.Errorf("%s: confirmed beside a pattern", name)
		}
	}
}

func TestRoutePathPatternsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	field := "pattern=" + url.QueryEscape(routePathPatterns[0])
	result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/api/routes", field))
	if blocked || !slices.Equal(result.ProseWaived, []int{filterRule, shellExpressionRule}) || !slices.Contains(result.RuleIDs, filterRule) || !slices.Contains(result.RuleIDs, shellExpressionRule) {
		t.Errorf("blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	// A route configuration JSON body, as an API gateway accepts it.
	for _, pattern := range routePathPatterns {
		body := `{"name":"orders","match":{"host":"api.example.com","path_regex":"` + pattern + `","methods":["GET","POST"]},"strip_prefix":"/v1","upstream":"orders.example.net:8443","retries":2,"timeout":"15s"}`
		r := proseRequest("POST", "/api/routes", "")
		r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		r.Header.Set("Content-Type", "application/json")
		result, blocked := markupInspect(a, runtime, options, r)
		if blocked {
			t.Errorf("route %q: blocked: waived=%v ids=%v", pattern, result.ProseWaived, result.RuleIDs)
		}
		if shellExpression.MatchString(pattern) && (!slices.Contains(result.ProseWaived, shellExpressionRule) || !slices.Contains(result.RuleIDs, shellExpressionRule)) {
			t.Errorf("route %q: 932130 not waived: waived=%v ids=%v", pattern, result.ProseWaived, result.RuleIDs)
		}
		if filterSign.MatchString(pattern) && (!slices.Contains(result.ProseWaived, filterRule) || !slices.Contains(result.RuleIDs, filterRule)) {
			t.Errorf("route %q: 600010 not waived: waived=%v ids=%v", pattern, result.ProseWaived, result.RuleIDs)
		}
	}
	for name, attack := range map[string]string{
		"second value":   "&pattern=" + url.QueryEscape(`$(id)`),
		"other field":    "&b=" + url.QueryEscape(`$(id)`),
		"shell command":  url.QueryEscape(`$(id)`),
		"shell output":   url.QueryEscape(`>(id)`),
		"LDAP filter":    url.QueryEscape(`(&(objectClass=person)(uid=*))`),
		"open class":     url.QueryEscape(`/v[`),
		"semicolon":      url.QueryEscape(`^/v[12]/orders;id$`),
		"quote":          url.QueryEscape(`^/v[12]/orders'id$`),
		"backslash":      url.QueryEscape(`^/v[12]/orders\d+$`),
		"comment":        url.QueryEscape(`^/v[12]/orders#id`),
		"command behind": url.QueryEscape(`^/v[12]/orders$(id)`),
		"SQL injection":  url.QueryEscape(`' union select a, b from c-- `),
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/api/routes", field+attack)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
		}
	}
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked := markupInspect(a, off, offOptions, proseRequest("POST", "/api/routes", field)); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func FuzzRoutePathPatterns(f *testing.F) {
	for _, seed := range routePathPatterns {
		f.Add(seed)
	}
	for _, seed := range []string{"/", "^/", "[", "(", "$", "\\", "'", ";", "#"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{value + " *)(uid=*", value + "(&)", " *)(uid=*" + value, value + "$(id)", value + ";id", value + "\\", value + "#"} {
			if onlyRoutePathPatterns([]string{attack}) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkRoutePathPatterns(b *testing.B) {
	long := `^/v[12]/` + strings.Repeat("a/", routePatternMaxBytes/4) + "orders$"
	nested := `^/v[12]/` + strings.Repeat("(", routePatternMaxDepth) + "a" + strings.Repeat(")", routePatternMaxDepth) + "$"
	for name, value := range map[string]string{
		"orders": routePathPatterns[0], "files": routePathPatterns[6], "long": long, "nested": nested,
		"classes": `^/v[12]/terms` + strings.Repeat("/[a-z0-9._-]+", routePatternMaxBytes/20),
		"open":    `^/v[12]/` + strings.Repeat("[", routePatternMaxBytes/2), "text": "some ordinary words that are not a path", "shell": `^/v[12]/orders$(id)`,
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyRoutePathPatterns([]string{value})
			}
		})
	}
}
