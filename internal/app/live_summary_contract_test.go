package app

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// The live summary's contract tests: every field the response carries and
// every field the Live page reads is a documented field of the management API
// area file. A new figure without a documented field fails here.

var (
	backtickSpan   = regexp.MustCompile("`([^`]+)`")
	identifierWord = regexp.MustCompile("[A-Za-z_][A-Za-z0-9_]*")
)

// docFieldTokens collects the identifier-shaped words inside backticked code
// spans of the given management API area files.
func docFieldTokens(t *testing.T, files ...string) map[string]bool {
	t.Helper()
	tokens := map[string]bool{}
	for _, file := range files {
		data, e := os.ReadFile(filepath.Join("..", "..", "docs", "management-api", file))
		if e != nil {
			t.Fatalf("read the management API area file %s: %v", file, e)
		}
		for _, span := range backtickSpan.FindAllStringSubmatch(string(data), -1) {
			for _, word := range identifierWord.FindAllString(span[1], -1) {
				tokens[word] = true
			}
		}
	}
	return tokens
}

// documentedSummaryTokens collects the documented field names of the live
// traffic summary area file.
func documentedSummaryTokens(t *testing.T) map[string]bool {
	t.Helper()
	return docFieldTokens(t, "08-dashboards.md")
}

// allAreaFieldTokens collects every documented field name across the
// management API area files.
func allAreaFieldTokens(t *testing.T) map[string]bool {
	t.Helper()
	entries, e := os.ReadDir(filepath.Join("..", "..", "docs", "management-api"))
	if e != nil {
		t.Fatal(e)
	}
	files := []string{}
	for _, entry := range entries {
		if !entry.IsDir() && areaFileName(entry.Name()) {
			files = append(files, entry.Name())
		}
	}
	if len(files) < 10 {
		t.Fatalf("management API area files found: %d", len(files))
	}
	return docFieldTokens(t, files...)
}

// summaryJSONFields walks the summary response types and collects every JSON
// field name a reader of the body can see. Embedded structs are flattened as
// encoding/json marshals them.
func summaryJSONFields(kind reflect.Type, out map[string]bool) {
	for kind.Kind() == reflect.Pointer || kind.Kind() == reflect.Slice || kind.Kind() == reflect.Array {
		kind = kind.Elem()
	}
	if kind.Kind() != reflect.Struct {
		return
	}
	for n := range kind.NumField() {
		field := kind.Field(n)
		if field.Anonymous {
			summaryJSONFields(field.Type, out)
			continue
		}
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if name == "" || name == "-" {
			continue
		}
		out[name] = true
		summaryJSONFields(field.Type, out)
	}
}

func TestLiveSummaryFieldsAreDocumented(t *testing.T) {
	documented := documentedSummaryTokens(t)
	fields := map[string]bool{}
	summaryJSONFields(reflect.TypeFor[liveSummary](), fields)
	if len(fields) < 60 {
		t.Fatalf("summary walk found only %d fields", len(fields))
	}
	for name := range fields {
		if !documented[name] {
			t.Errorf("summary field %q is not documented in docs/management-api/08-dashboards.md", name)
		}
	}
	// The documented parts must actually exist on the response.
	parts := []string{"status", "incidents", "totals", "applications", "sources", "timeline", "top", "groups", "coverage"}
	for _, part := range parts {
		if !fields[part] {
			t.Errorf("documented part %q is missing from the summary response", part)
		}
	}
}

// pageTypeFields extracts the top-level field names of the named TypeScript
// type blocks from one page source file.
func pageTypeFields(source string, names []string) map[string]bool {
	fields := map[string]bool{}
	for _, name := range names {
		marker := "type " + name + " = {"
		start := strings.Index(source, marker)
		if start < 0 {
			continue
		}
		body := source[start+len(marker):]
		depth, end := 1, -1
		for i, r := range body {
			switch r {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					end = i
				}
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			continue
		}
		for _, line := range strings.Split(body[:end], "\n") {
			line = strings.TrimSpace(line)
			key, _, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			key = strings.TrimSuffix(strings.TrimSpace(key), "?")
			if key != "" && !strings.ContainsAny(key, " (") {
				fields[key] = true
			}
		}
	}
	return fields
}

func TestLivePageFieldsAreDocumented(t *testing.T) {
	documented := allAreaFieldTokens(t)
	web, e := filepath.Abs(filepath.Join("..", "..", "web", "src"))
	if e != nil {
		t.Fatal(e)
	}
	sources := []struct {
		file  string
		types []string
	}{
		{
			"live-types.ts",
			[]string{
				"LiveMapPoint", "LiveCounts", "LiveAdvice", "LiveStatus", "LiveNameID",
				"LiveSourceCount", "LiveAddressCount", "LiveIncident", "LiveIncidents",
				"LiveTotals", "LiveApplication", "LiveApplications", "LiveGateway",
				"LiveCountry", "LiveSources", "LiveTimeline", "LiveKindCount",
				"LiveRuleCount", "LiveTop", "LiveLoss", "LiveCoverage", "LiveFilters",
				"LiveSummary", "LiveEvent", "LiveFeed",
			},
		},
	}
	seen := 0
	for _, source := range sources {
		data, e := os.ReadFile(filepath.Join(web, source.file))
		if e != nil {
			t.Fatalf("read the Live page source %s: %v", source.file, e)
		}
		text := string(data)
		fields := pageTypeFields(text, source.types)
		if len(fields) == 0 {
			t.Fatalf("%s: no Live page response types found", source.file)
		}
		for name := range fields {
			seen++
			if !documented[name] {
				t.Errorf("Live page field %q (%s) is not a documented field of the management API", name, source.file)
			}
		}
		// Fields the page reads inline from the live-traffic report object.
		for _, match := range regexp.MustCompile(`report\.([a-z_]+)`).FindAllStringSubmatch(text, -1) {
			seen++
			if !documented[match[1]] {
				t.Errorf("Live page reads undocumented report field %q in %s", match[1], source.file)
			}
		}
	}
	if seen < 30 {
		t.Fatalf("only %d Live page fields checked", seen)
	}
}
