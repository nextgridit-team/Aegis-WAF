package app

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProtectionWebsocketStatusShape(t *testing.T) {
	off, err := compileProtection(defaultProtection())
	if err != nil {
		t.Fatal(err)
	}
	observe, err := compileProtection(defaultProtection())
	if err != nil {
		t.Fatal(err)
	}
	observe.websocket = &compiledWebsocket{Mode: "observe", Allow: true, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	block, err := compileProtection(defaultProtection())
	if err != nil {
		t.Fatal(err)
	}
	block.websocket = &compiledWebsocket{Mode: "block", Allow: true, MaxMessageBytes: 65536, MaxMessagesPerSecond: 100, MaxOpenPerClient: 10}
	cases := []struct {
		name     string
		scopes   []protectionScopeStatus
		wantMode string
		checked  bool
	}{
		{name: "off", scopes: []protectionScopeStatus{{WebSocket: websocketStatusFor(off)}}, wantMode: "off"},
		{name: "observe checks", scopes: []protectionScopeStatus{{WebSocket: websocketStatusFor(observe)}}, wantMode: "observe", checked: true},
		{name: "block checks", scopes: []protectionScopeStatus{{WebSocket: websocketStatusFor(block)}}, wantMode: "block", checked: true},
		{name: "mixed scopes", scopes: []protectionScopeStatus{{WebSocket: websocketStatusFor(off)}, {WebSocket: websocketStatusFor(block)}}, wantMode: "mixed", checked: true},
	}
	for _, test := range cases {
		status := summarizeWebsocketScopes(test.scopes)
		if status.Mode != test.wantMode || status.MessagesChecked != test.checked {
			t.Errorf("%s: websocket status = %+v, want mode=%s checked=%v", test.name, status, test.wantMode, test.checked)
		}
		raw, err := json.Marshal(status)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"messages_checked"`) {
			t.Errorf("%s: JSON lacks messages_checked: %s", test.name, raw)
		}
	}
	summary := summarizeProtectionStatus([]protectionScopeStatus{
		{Addresses: []string{}, Level: protectionStateProtected, Policies: []protectionScopePolicy{{ID: 1, Name: "Observe WS", Mode: "observe"}}, WebSocket: websocketStatusFor(observe)},
	}, localProtectionState{})
	if summary.State != protectionStateProtected || summary.WebSocket.Mode != "observe" || !summary.WebSocket.MessagesChecked {
		t.Fatalf("protection status summary websocket = %+v", summary)
	}
}
