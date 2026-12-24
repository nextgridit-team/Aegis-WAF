package app

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func templateForm(t *testing.T, body string) (*App, *managedSignatureRuntime, managedSignatureOptions, *http.Request) {
	t.Helper()
	a, runtime, options := decodeRuntime(t, "block", nil)
	req, e := http.NewRequestWithContext(context.Background(), "POST", "http://template.test/admin/t", strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return a, runtime, options, req
}

// TestPlaceholdersPassWithEvidence: values whose every $ belongs to a naming
// placeholder are not blocked, and the two rules stay in the evidence.
func TestPlaceholdersPassWithEvidence(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"duration":      "body=build+%23%7B%7Bbuild.id%7D%7D+finished+after+%24%7Bduration%7D+s",
		"name":          "body=Hi+%24%7Bname%7D%2C+your+order+is+on+its+way.",
		"dotted path":   "body=Dear+%24%7Buser.first_name%7D+%24%7Buser.last_name%7D%2C+welcome+back.",
		"several":       "body=%24%7Ba%7D+%24%7Bb.c%7D+%24%7Bd%7D+%24%7Be.f%7D",
		"amount beside": "body=Your+invoice+of+%24100+is+due%3B+pay+by+%24%7Bdue_date%7D.",
		"trailing sign": "body=Total%3A+%2450+and+%24%7Btax%7D",
	} {
		a, runtime, options, req := templateForm(t, body)
		result, blocked, _ := a.inspectManaged(runtime, options, req, netip.MustParseAddr("203.0.113.4"))
		if blocked || len(result.TemplateWaived) == 0 {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", name, blocked, result.TemplateWaived, result.RuleIDs)
		}
	}
	// JSON values confirm the same way.
	a, runtime, options := decodeRuntime(t, "block", nil)
	req, e := http.NewRequestWithContext(context.Background(), "POST", "http://template.test/admin/translations", strings.NewReader(`{"welcome": "Hello ${name}!", "footer": "Sent to ${user.email}."}`))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Content-Type", "application/json")
	result, blocked, _ := a.inspectManaged(runtime, options, req, netip.MustParseAddr("203.0.113.4"))
	if blocked || len(result.TemplateWaived) == 0 {
		t.Errorf("json: blocked=%v waived=%v ids=%v", blocked, result.TemplateWaived, result.RuleIDs)
	}
}

// TestPlaceholderLookAlikesStayBlocked: every other ${...} shape, and hits
// beside a clean placeholder, still block.
func TestPlaceholderLookAlikesStayBlocked(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"IFS":            "t=cat+%24%7BIFS%7D%2Fetc%2Fpasswd",
		"IFS in word":    "t=c%24%7BIFS%7Dat+%2Fetc%2Fpasswd",
		"default value":  "t=%24%7Bx%3A-y%7D",
		"assignment":     "t=%24%7Bx%3D%7Bpath%7D%7D",
		"nested":         "t=%24%7B%24%7Bx%7D%7D",
		"bracket":        "t=%24%7Bpath%5B0%5D%7D",
		"call":           "t=%24%7Bexec%28%27id%27%29%7D",
		"lookup":         "t=%24%7Bjndi%3Aldap%3A%2F%2F203.0.113.9%7D",
		"reserved class": "t=%24%7Bclass%7D",
		"bare word":      "t=%3B+cat+%24HOME%2Fsecret",
		"command beside": "body=Hi+%24%7Buser.name%7D%2C+please+run+%3B+cat+%2Fetc%2Fpasswd",
		"sql beside":     "body=Hi+%24%7Buser.name%7D%2C+x%27+UNION+SELECT+login+FROM+accounts--+-",
		"second value":   "t=Hi+%24%7Bname%7D&q=%24%7BIFS%7D",
	} {
		a, runtime, options, req := templateForm(t, body)
		result, blocked, _ := a.inspectManaged(runtime, options, req, netip.MustParseAddr("203.0.113.4"))
		if !blocked {
			t.Errorf("%s: passed, ids=%v waived=%v", name, result.RuleIDs, result.TemplateWaived)
		}
	}
}

// TestPlaceholderSetting: off restores the refusal.
func TestPlaceholderSetting(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", func(o *managedSignatureOptions) { o.TemplateConfirmation = "off" })
	req, e := http.NewRequestWithContext(context.Background(), "POST", "http://template.test/admin/t", strings.NewReader("body=Hi+%24%7Bname%7D"))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	result, blocked, _ := a.inspectManaged(runtime, options, req, netip.MustParseAddr("203.0.113.4"))
	if !blocked || len(result.TemplateWaived) != 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.TemplateWaived)
	}
}

// TestPlaceholderValue: the unit shape of the confirmation.
func TestPlaceholderValue(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{
		"Hi ${name}!":                        true,
		"took ${duration} s":                 true,
		"Hi ${user.name}":                    true,
		"${a} ${b.c} ${d}":                   true,
		"$100 and ${tax}":                    true,
		"Total: $50":                         false,
		"":                                   false,
		"no dollars":                         false,
		"<p>(from 9 am)</p>":                 false,
		"${x:-y}":                            false,
		"${x=${path}}":                       false,
		"${${x}}":                            false,
		"${path[0]}":                         false,
		"${exec('id')}":                      false,
		"${jndi:ldap://x}":                   false,
		"${IFS}":                             false,
		"${class}":                           false,
		"${}":                                false,
		"${name":                             false,
		"a $HOME path":                       false,
		"$HOME":                              false,
		"${" + strings.Repeat("n", 65) + "}": false,
	} {
		if got := templateValue(value); got != want {
			t.Errorf("%q: got %v want %v", value, got, want)
		}
	}
	var many strings.Builder
	many.WriteString(strings.Repeat("${x} ", 33))
	if templateValue(many.String()) {
		t.Error("33 placeholders confirmed")
	}
}

// TestPlaceholderHeaderAndPath: header and path arguments never confirm.
func TestPlaceholderHeaderAndPath(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	req, e := http.NewRequestWithContext(context.Background(), "POST", "http://template.test/admin/t", strings.NewReader("t=1"))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Template", "Hi ${name}")
	result, blocked, _ := a.inspectManaged(runtime, options, req, netip.MustParseAddr("203.0.113.4"))
	if !blocked || len(result.TemplateWaived) != 0 {
		t.Errorf("header: blocked=%v waived=%v ids=%v", blocked, result.TemplateWaived, result.RuleIDs)
	}
	_ = url.Values{}
}
