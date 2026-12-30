package app

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

func decodeSingleSecurityEvent(t *testing.T, output []byte) map[string]any {
	t.Helper()
	if bytes.Count(output, []byte("\n")) != 1 || !utf8.Valid(output) {
		t.Fatalf("event is not one valid UTF-8 JSON line: %q", output)
	}
	var record map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(output), &record); err != nil {
		t.Fatalf("event is not valid JSON: %v: %s", err, output)
	}
	return record
}

func TestSecurityEventPathClassAndHostileUserAgentStayOneLine(t *testing.T) {
	hostilePath := "/search/\"quoted\"/line\nbreak/\x1b[31mred/12345?token=secret"
	class := normalizePathClass(hostilePath)
	if strings.Contains(class, "12345") || strings.Contains(class, "?") || !strings.Contains(class, "{id}") {
		t.Fatalf("path class was not normalized: %q", class)
	}
	rawAgent := "\"browser\"\nnext\r\x1b[31m\u009b2J\x00" + strings.Repeat("x", 2000) + string([]byte{0xff, 0xfe})
	event := accessEvent{
		at:               time.Now(),
		status:           200,
		pathClass:        class,
		includeUserAgent: true,
		userAgent:        sanitizeSecurityEventUserAgent(rawAgent),
	}
	var output bytes.Buffer
	if err := emitSecurityEvent(slog.New(slog.NewJSONHandler(&output, nil)), event); err != nil {
		t.Fatal(err)
	}
	if bytes.ContainsAny(output.Bytes(), "\x1b\x00") {
		t.Fatalf("raw control byte reached stdout: %q", output.Bytes())
	}
	record := decodeSingleSecurityEvent(t, output.Bytes())
	if record["path_class"] != class {
		t.Fatalf("path_class = %v, want %q", record["path_class"], class)
	}
	agent, ok := record["user_agent"].(string)
	if !ok || len(agent) > securityEventUserAgentMaxBytes || !utf8.ValidString(agent) {
		t.Fatalf("user_agent is invalid or over bound: %q (%d)", agent, len(agent))
	}
	for _, r := range agent {
		if unicode.IsControl(r) {
			t.Fatalf("user_agent kept a control character %U: %q", r, agent)
		}
	}
}

func TestSecurityEventUserAgentIsOptIn(t *testing.T) {
	var output bytes.Buffer
	if err := emitSecurityEvent(slog.New(slog.NewJSONHandler(&output, nil)), accessEvent{at: time.Now(), status: 200, pathClass: "/login"}); err != nil {
		t.Fatal(err)
	}
	record := decodeSingleSecurityEvent(t, output.Bytes())
	if record["path_class"] != "/login" {
		t.Fatalf("path_class = %v", record["path_class"])
	}
	if _, ok := record["user_agent"]; ok {
		t.Fatalf("user_agent emitted without opt-in: %s", output.String())
	}
	output.Reset()
	event := accessEvent{at: time.Now(), status: 200, pathClass: "/login", includeUserAgent: true, userAgent: ""}
	if err := emitSecurityEvent(slog.New(slog.NewJSONHandler(&output, nil)), event); err != nil {
		t.Fatal(err)
	}
	record = decodeSingleSecurityEvent(t, output.Bytes())
	if agent, ok := record["user_agent"]; !ok || agent != "" {
		t.Fatalf("opted-in empty user_agent missing: %s", output.String())
	}
}

func TestSanitizeSecurityEventUserAgentEscapesControlsAndBounds(t *testing.T) {
	raw := "Mozilla/5.0 \"x\"\r\n\x1b[31m\u009b2J" + strings.Repeat("a", 4096) + string([]byte{0xff, 0xfe})
	got := sanitizeSecurityEventUserAgent(raw)
	if len(got) > securityEventUserAgentMaxBytes || !utf8.ValidString(got) {
		t.Fatalf("sanitized agent over bound or invalid: %q (%d)", got, len(got))
	}
	for _, r := range got {
		if unicode.IsControl(r) {
			t.Fatalf("control character %U survived: %q", r, got)
		}
	}
	for _, want := range []string{`\u001b`, `\u009b`, `\n`, `\r`} {
		if !strings.Contains(got, want) {
			t.Fatalf("escaped control %q missing from %q", want, got)
		}
	}
}

func TestEarlyAccessEventPathClassExcludesRequestSecrets(t *testing.T) {
	a := &App{cfg: Config{SecurityEventUserAgent: true}}
	r := httptest.NewRequestWithContext(context.Background(), "POST", "http://app.test/users/12345?token=secret-query", strings.NewReader("body-secret"))
	r.Header.Set("Cookie", "session=secret-cookie")
	r.Header.Set("Authorization", "Bearer secret-auth")
	r.Header.Set("User-Agent", "Probe\t/1.0")
	event := a.earlyAccessEvent(earlyRequest{r: r, status: 200, source: "gateway_error"})
	var output bytes.Buffer
	if err := emitSecurityEvent(slog.New(slog.NewJSONHandler(&output, nil)), event); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	for _, secret := range []string{"secret-query", "secret-cookie", "secret-auth", "body-secret"} {
		if strings.Contains(text, secret) {
			t.Fatalf("request secret %q leaked into stdout event: %s", secret, text)
		}
	}
	record := decodeSingleSecurityEvent(t, output.Bytes())
	if record["path_class"] != "/users/{id}" {
		t.Fatalf("path_class = %v, want /users/{id}", record["path_class"])
	}
	if _, ok := record["user_agent"].(string); !ok {
		t.Fatalf("opted-in user_agent missing: %s", text)
	}
}

func TestStoredAccessRecordExportCarriesPathClassWithoutUserAgent(t *testing.T) {
	event := accessEventFromStoredRecord(storedAccessRecord{At: time.Now(), Status: 200, PathClass: "/login"}, "access:1")
	var output bytes.Buffer
	if err := emitSecurityEvent(slog.New(slog.NewJSONHandler(&output, nil)), event); err != nil {
		t.Fatal(err)
	}
	record := decodeSingleSecurityEvent(t, output.Bytes())
	if record["path_class"] != "/login" {
		t.Fatalf("path_class = %v", record["path_class"])
	}
	if _, ok := record["user_agent"]; ok {
		t.Fatalf("historical export invented a user_agent: %s", output.String())
	}
}

func TestLoadSecurityEventSettings(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
		fail  bool
	}{
		{"", false, false},
		{"true", true, false},
		{"TRUE", true, false},
		{"false", false, false},
		{"maybe", false, true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("SECURITY_EVENT_USER_AGENT", tc.value)
			var c Config
			err := loadSecurityEventSettings(&c)
			if tc.fail {
				if err == nil {
					t.Fatal("invalid value accepted")
				}
				return
			}
			if err != nil || c.SecurityEventUserAgent != tc.want {
				t.Fatalf("err=%v enabled=%v want=%v", err, c.SecurityEventUserAgent, tc.want)
			}
		})
	}
}

// The application-access gate builds its request rows from the live request,
// so they carry the same path_class and opt-in user_agent as every other
// request record.
func TestApplicationAuthEventCarriesPathClassAndOptInUserAgent(t *testing.T) {
	a := &App{cfg: Config{SecurityEventUserAgent: true}, access: make(chan accessEvent, 4)}
	r := httptest.NewRequestWithContext(context.Background(), "POST", "http://app.example.com/some/login/path/12345?token=secret-query", strings.NewReader("body-secret"))
	r.RemoteAddr = "192.0.2.10:1234"
	r.Header.Set("Cookie", "session=secret-cookie")
	r.Header.Set("Authorization", "Bearer secret-auth")
	r.Header.Set("User-Agent", "Probe	/1.0")
	a.logApplicationAuthRequest(r, Site{ID: 1, Name: "Portal"}, time.Now(), http.StatusUnauthorized, "request-1")
	event := <-a.access
	var output bytes.Buffer
	if err := emitSecurityEvent(slog.New(slog.NewJSONHandler(&output, nil)), event); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	for _, secret := range []string{"secret-query", "secret-cookie", "secret-auth", "body-secret"} {
		if strings.Contains(text, secret) {
			t.Fatalf("request secret %q leaked into stdout event: %s", secret, text)
		}
	}
	record := decodeSingleSecurityEvent(t, output.Bytes())
	if record["path_class"] != "/some/login/path/{id}" {
		t.Fatalf("path_class = %v, want /some/login/path/{id}", record["path_class"])
	}
	if _, ok := record["user_agent"].(string); !ok {
		t.Fatalf("opted-in user_agent missing: %s", text)
	}
}

func TestApplicationAuthEventOmitsUserAgentWithoutOptIn(t *testing.T) {
	a := &App{access: make(chan accessEvent, 4)}
	r := httptest.NewRequestWithContext(context.Background(), "GET", "http://app.example.com"+applicationAuthPrefix+"login?next=x", nil)
	r.RemoteAddr = "192.0.2.10:1234"
	r.Header.Set("User-Agent", "Probe/1.0")
	a.logApplicationAuthRequest(r, Site{ID: 1, Name: "Portal"}, time.Now(), http.StatusUnauthorized, "request-2")
	event := <-a.access
	var output bytes.Buffer
	if err := emitSecurityEvent(slog.New(slog.NewJSONHandler(&output, nil)), event); err != nil {
		t.Fatal(err)
	}
	record := decodeSingleSecurityEvent(t, output.Bytes())
	if record["path_class"] != applicationAuthPrefix+"login" {
		t.Fatalf("path_class = %v, want %q", record["path_class"], applicationAuthPrefix+"login")
	}
	if _, ok := record["user_agent"]; ok {
		t.Fatalf("user_agent emitted without opt-in: %s", output.String())
	}
}
