package app

import (
	"encoding/json"
	"fmt"
	"testing"
)

// TestPolicyRuleSetWatchRouteDefaults pins the opt-in contract over HTTP: the
// setting is off by default, reading it returns the defaults, and turning it
// on starts watching the newer bundled set with the setting's defaults.
func TestPolicyRuleSetWatchRouteDefaults(t *testing.T) {
	a, _, api, site, _ := captchaFixture(t)
	oldSet := testPolicyRuleSet(t, a, "watch-http", "REQUEST-999-WATCH-HTTP.conf", "SecRuleRemoveById 942100\n")
	id := testPolicyWithOldSet(t, api, site, oldSet, "Watch HTTP policy")
	var policy struct {
		Revision     int64                      `json:"revision"`
		RuleSetWatch map[string]json.RawMessage `json:"rule_set_watch"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/policies/%d", id), nil, 200), &policy); e != nil {
		t.Fatal(e)
	}
	if policy.RuleSetWatch == nil || string(policy.RuleSetWatch["enabled"]) != "false" || string(policy.RuleSetWatch["state"]) != `"off"` {
		t.Fatalf("watch setting must be off by default: %+v", policy.RuleSetWatch)
	}
	var getting struct {
		Enabled             bool   `json:"enabled"`
		WindowMinutes       int    `json:"window_minutes"`
		MinComparedRequests int    `json:"min_compared_requests"`
		AllowedResult       string `json:"allowed_result"`
		State               string `json:"state"`
	}
	if e := json.Unmarshal(api.call("GET", fmt.Sprintf("/api/policies/%d/rule-set-watch", id), nil, 200), &getting); e != nil {
		t.Fatal(e)
	}
	if getting.Enabled || getting.WindowMinutes != 60 || getting.MinComparedRequests != 20 || getting.AllowedResult != "clean" || getting.State != "off" {
		t.Fatalf("default watch setting wrong: %+v", getting)
	}
	var started struct {
		Enabled bool   `json:"enabled"`
		State   string `json:"state"`
	}
	if e := json.Unmarshal(api.call("PUT", fmt.Sprintf("/api/policies/%d/rule-set-watch", id), map[string]any{"revision": policy.Revision, "enabled": true}, 200), &started); e != nil {
		t.Fatal(e)
	}
	if !started.Enabled || started.State != "watching" {
		t.Fatalf("enabling the watch did not start watching: %+v", started)
	}
}
