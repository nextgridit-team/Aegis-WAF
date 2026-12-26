package app

import (
	"encoding/json"
	"testing"
)

func TestLiveEventClassifyAddsKindRulesAndObserved(t *testing.T) {
	raw := []byte(`[
		{"id":1,"blocked":false,"kind_reason":"","rule_set":"","result":"allowed"},
		{"id":2,"blocked":true,"kind_reason":"managed:942","rule_set":"942100,949110","result":"blocked"},
		{"id":3,"blocked":false,"kind_reason":"network:geo_block","rule_set":"","result":"observed"}
	]`)
	encoded, e := liveEventClassify(raw)
	if e != nil {
		t.Fatal(e)
	}
	var events []map[string]any
	if e = json.Unmarshal(encoded, &events); e != nil {
		t.Fatal(e)
	}
	if len(events) != 3 {
		t.Fatalf("classified %d events, want 3", len(events))
	}
	if _, ok := events[0]["kind_reason"]; ok {
		t.Fatal("raw reason stayed on the event")
	}
	if _, ok := events[0]["rule_set"]; ok {
		t.Fatal("raw rule set stayed on the event")
	}
	if events[0]["kind"] != "" || events[0]["kind_name"] != "" || events[0]["observed"] != false {
		t.Fatalf("allowed event = %+v", events[0])
	}
	if events[1]["kind"] != "sql_injection" || events[1]["kind_name"] != "SQL injection" || events[1]["observed"] != false {
		t.Fatalf("blocked event = %+v", events[1])
	}
	rules, ok := events[1]["rule_ids"].([]any)
	if !ok || len(rules) != 2 || rules[0] != "942100" || rules[1] != "949110" {
		t.Fatalf("blocked event rule ids = %+v", events[1]["rule_ids"])
	}
	if events[2]["kind"] != "country" || events[2]["kind_name"] != "Country" || events[2]["observed"] != true {
		t.Fatalf("observed event = %+v", events[2])
	}
}
