package app

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestManagedTargetsNameOnlyAttackingParameter(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	attack := "1' OR '1'='1"
	for _, test := range []struct {
		name, method, target, contentType, body string
	}{
		{name: "query", method: "GET", target: "/item?id=1&q=" + url.QueryEscape(attack)},
		{name: "form", method: "POST", target: "/item", contentType: "application/x-www-form-urlencoded", body: "id=1&q=" + url.QueryEscape(attack)},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, blocked, status := a.inspectManaged(runtime, options, decodeRequest(test.method, test.target, test.contentType, test.body, nil), ip)
			if !blocked || status != http.StatusForbidden {
				t.Fatalf("attack not blocked: blocked=%v status=%d result=%+v", blocked, status, result)
			}
			if !slices.Equal(result.Targets[942100], []string{"ARGS:q"}) {
				t.Fatalf("rule 942100 targets = %v, want ARGS:q only", result.Targets[942100])
			}
			if _, ok := result.Targets[949110]; ok {
				t.Fatalf("scoring rule 949110 must be omitted from targets: %v", result.Targets)
			}
			if !result.TargetsUntrusted {
				t.Fatal("target names are not marked untrusted")
			}
			for id, names := range result.Targets {
				for _, name := range names {
					if name == "ARGS:id" || strings.Contains(name, "OR") {
						t.Fatalf("rule %d named a benign parameter or a value: %q", id, name)
					}
				}
			}
			encoded, e := json.Marshal(result)
			if e != nil {
				t.Fatal(e)
			}
			var payload map[string]any
			if e = json.Unmarshal(encoded, &payload); e != nil {
				t.Fatal(e)
			}
			if _, ok := payload["targets"]; !ok {
				t.Fatalf("response lacks targets field: %s", encoded)
			}
			if payload["targets_untrusted"] != true {
				t.Fatalf("response lacks targets_untrusted marker: %s", encoded)
			}
		})
	}
}

func TestManagedTargetsBoundedAndCapped(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	ip := netip.MustParseAddr("203.0.113.4")
	attack := "1' OR '1'='1"
	values := url.Values{}
	for i := 0; i <= 24; i++ {
		values.Set("f"+strconv.Itoa(i), attack)
	}
	result, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("GET", "/item?"+values.Encode(), "", "", nil), ip)
	if !blocked {
		t.Fatal("attack not blocked")
	}
	total := 0
	for id, names := range result.Targets {
		if id == 949110 {
			t.Fatalf("scoring rule 949110 recorded targets: %v", names)
		}
		total += len(names)
		for _, name := range names {
			if len(name) > 160 || !utf8.ValidString(name) || strings.Contains(name, attack) {
				t.Fatalf("rule %d target %q violates name bounds or carries a value", id, name)
			}
		}
	}
	if total == 0 || total > 16 {
		t.Fatalf("target names per request = %d, want 1–16", total)
	}
	longResult, blocked, _ := a.inspectManaged(runtime, options, decodeRequest("GET", "/item?"+url.Values{strings.Repeat("é", 100): {attack}}.Encode(), "", "", nil), ip)
	if !blocked {
		t.Fatal("long-name attack not blocked")
	}
	found := false
	for _, names := range longResult.Targets {
		for _, name := range names {
			if strings.HasPrefix(name, "ARGS:é") {
				found = true
				if len(name) > 160 || len(name) < 150 || !utf8.ValidString(name) {
					t.Fatalf("long target name not bounded on a rune boundary: %q (%d bytes)", name, len(name))
				}
			}
		}
	}
	if !found {
		t.Fatalf("long parameter name not recorded: %v", longResult.Targets)
	}
}
