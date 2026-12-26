package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

// directoryNames are distinguished names a directory connection setting
// holds.
var directoryNames = []string{
	"cn=reader,ou=Service Accounts,dc=example,dc=org",
	"ou=People,dc=example,dc=org",
	"cn=bind,ou=Mail Servers,dc=example,dc=org",
	"CN=Reader,OU=Service Accounts,O=Example,C=US",
	"cn=svc-directory,ou=Service Accounts,o=Example Ltd,c=US",
	"uid=dmoss,ou=Staff,dc=example,dc=org",
	"cn=reader,ou=Service Accounts, dc=example, dc=org",
	"cn=Dana Moss,ou=Finance,o=Example,c=DE",
	"cn=sh,ou=People,dc=example,dc=org",
}

// directoryFilters are user and group filters a directory connection setting
// holds, with the placeholder their query fills.
var directoryFilters = []string{
	"(&(objectClass=person)(uid=%s))",
	"(&(objectClass=groupOfNames)(member=%s))",
	"(&(objectClass=user)(sAMAccountName=%s))",
	"(&(uid=%s)(objectClass=inetOrgPerson))",
	"(&(objectClass=person)(cn=Directory Admins))",
	"(&(memberOf=%s)(objectClass=groupOfNames))",
	"(&(objectClass=person)(userPrincipalName=%s))",
	"(&(objectClass=posixAccount)(homeDirectory=x))",
	"(&(uid=%s))",
}

func TestDirectorySettings(t *testing.T) {
	t.Parallel()
	for _, value := range slices.Concat(directoryNames, directoryFilters) {
		if !onlyDirectorySettings([]string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	if !onlyDirectorySettings([]string{"", directoryNames[0]}) {
		t.Error("an empty value beside a setting must not refuse it")
	}
	if onlyDirectorySettings(nil) || onlyDirectorySettings([]string{"", ""}) || onlyDirectorySettings([]string{"dir.example.org"}) {
		t.Error("wrong verdict on none, on only empty values, or without a setting")
	}
	if !onlyDirectorySettings([]string{directoryFilters[0], directoryFilters[1]}) {
		t.Error("two settings of one field are not confirmed")
	}
	big := strings.TrimSuffix(strings.Repeat("cn="+strings.Repeat("a", 240)+",", directoryDNMaxPairs), ",")
	if !onlyDirectorySettings([]string{big}) || onlyDirectorySettings([]string{big, big}) {
		t.Error("the size is not bounded over all values")
	}
	huge := "cn=reader,dc=" + strings.Repeat("a", directoryMaxBytes)
	if onlyDirectorySettings([]string{huge}) {
		t.Error("an over-limit value was confirmed")
	}
}

func TestDirectorySettingAttacks(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"wildcard filter":      `(&(objectClass=person)(uid=*))`,
		"wildcard name":        `cn=*,ou=People,dc=example,dc=org`,
		"or filter":            `(|(uid=%s)(cn=%s))`,
		"and-or filter":        `(&(uid=%s)(|(cn=reader)(cn=admin)))`,
		"not filter":           `(&(uid=%s)(!(cn=reader)))`,
		"negated name":         `cn=reader,!ou=People,dc=example,dc=org`,
		"backslash filter":     `(&(uid=\2a)(objectClass=person))`,
		"backslash name":       `cn=reader\,ou=People,dc=example,dc=org`,
		"unclosed filter":      `(&(objectClass=person)(uid=%s)`,
		"extra close":          `(&(objectClass=person)(uid=%s)))`,
		"extra clause after":   `(&(objectClass=person)(uid=%s))(cn=admin)`,
		"extra clause inside":  `(&(objectClass=person)(uid=%s)(cn=admin))`,
		"second placeholder":   `(&(uid=%s)(cn=%s))`,
		"text before filter":   `see (&(objectClass=person)(uid=%s))`,
		"text after filter":    `(&(objectClass=person)(uid=%s)) and more`,
		"single assertion":     `(uid=kim)`,
		"one name pair":        `cn=Service Accounts`,
		"unknown type":         `foo=Service Accounts,bar=People`,
		"quote in name":        `cn=re"ader,ou=People,dc=example,dc=org`,
		"quote in filter":      `(&(objectClass=person)(uid="reader"))`,
		"apostrophe in name":   `cn=O'Brien,ou=People,dc=example,dc=org`,
		"semicolon in name":    `cn=reader;id,ou=People,dc=example,dc=org`,
		"semicolon in filter":  `(&(objectClass=person)(uid=%s);)`,
		"pipe in name":         `cn=reader,ou=People,dc=example,dc=org|id`,
		"ampersand in name":    `cn=reader,ou=Service Accounts&id,dc=example,dc=org`,
		"dollar in name":       `cn=reader,ou=Service Accounts,dc=$HOME`,
		"backtick in filter":   "(&(objectClass=person)(uid=`id`))",
		"newline in name":      "cn=reader,dc=example\nid",
		"tab in name":          "cn=reader,\tdc=example",
		"encoded sign":         `(&(objectClass=person)(uid=%29))`,
		"percent in name":      `cn=reader,ou=People,dc=exam%70le,dc=org`,
		"control character":    "cn=reader,dc=exa\x01mple,dc=org",
		"NUL":                  "cn=reader,dc=example\x00,dc=org",
		"invalid UTF-8":        "cn=reader,dc=example\xff,dc=org",
		"blank around comma":   `cn=reader,  ou=People,dc=example,dc=org`,
		"blank around value":   `cn= reader,ou=People,dc=example,dc=org`,
		"leading text in name": `x cn=reader,dc=example,dc=org`,
		"slash in name":        `cn=reader,ou=Service Accounts,dc=example,dc=org/../x`,
	} {
		if onlyDirectorySettings([]string{value}) {
			t.Errorf("%s: confirmed %.90q", name, value)
		}
		for _, allowed := range []string{directoryNames[0], directoryFilters[0]} {
			if onlyDirectorySettings([]string{allowed, value}) || onlyDirectorySettings([]string{value, allowed}) {
				t.Errorf("%s: confirmed beside a setting", name)
			}
		}
	}
}

func TestDirectorySettingsPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	probes := []struct {
		name, field string
		rule        int
	}{
		{"name", "bind_dn=" + url.QueryEscape("cn=reader,ou=Service Accounts,dc=example,dc=org"), unixCommandRule},
		{"short command name", "bind_dn=" + url.QueryEscape("cn=sh,ou=People,dc=example,dc=org"), unixShortCommandRule},
		{"filter", "user_filter=" + url.QueryEscape("(&(objectClass=person)(uid=%s))"), filterRule},
	}
	for _, probe := range probes {
		result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/admin/settings/ldap", probe.field))
		if blocked || !slices.Contains(result.ProseWaived, probe.rule) || !slices.Contains(result.RuleIDs, probe.rule) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", probe.name, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	form := "host=ldap.example.org&port=636&base_dn=" + url.QueryEscape("ou=People,dc=example,dc=org") +
		"&bind_dn=" + url.QueryEscape("cn=reader,ou=Service Accounts,dc=example,dc=org") +
		"&user_filter=" + url.QueryEscape("(&(objectClass=person)(uid=%s))") + "&group_attr=memberOf"
	result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/admin/settings/ldap", form))
	if blocked || !slices.Contains(result.ProseWaived, filterRule) || !slices.Contains(result.ProseWaived, unixCommandRule) {
		t.Errorf("settings form: blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	document := `{"host":"ldap.example.org","base_dn":"dc=example,dc=org",` +
		`"bind_dn":"cn=reader,ou=Service Accounts,dc=example,dc=org",` +
		`"user_filter":"(&(objectClass=person)(uid=%s))"}`
	result, blocked = markupInspect(a, runtime, options, decodeRequest("POST", "/admin/settings/ldap", "application/json", document, nil))
	if blocked || !slices.Contains(result.ProseWaived, filterRule) || !slices.Contains(result.ProseWaived, unixCommandRule) {
		t.Errorf("settings JSON: blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	if _, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/admin/settings/ldap", "group_attr=memberOf")); blocked {
		t.Error("a setting with no directory name or filter must pass as before")
	}
}

func TestDirectorySettingsKeepsAttacksBlocked(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	settings := "bind_dn=" + url.QueryEscape("cn=reader,ou=Service Accounts,dc=example,dc=org") +
		"&user_filter=" + url.QueryEscape("(&(objectClass=person)(uid=%s))")
	for name, attack := range map[string]string{
		"second value":  "&user_filter=" + url.QueryEscape("(&(uid=*))"),
		"other field":   "&other=" + url.QueryEscape("(&(uid=*))"),
		"wildcard":      "&user_filter=" + url.QueryEscape("(&(objectClass=person)(uid=*))"),
		"or filter":     "&user_filter=" + url.QueryEscape("(|(uid=%s)(cn=%s))"),
		"not filter":    "&user_filter=" + url.QueryEscape("(&(uid=%s)(!(cn=*)))"),
		"backslash":     "&bind_dn=" + url.QueryEscape(`cn=reader\,ou=People,dc=example,dc=org`),
		"unbalanced":    "&user_filter=" + url.QueryEscape("(&(objectClass=person)(uid=%s)"),
		"extra clause":  "&user_filter=" + url.QueryEscape("(&(objectClass=person)(uid=%s))(cn=admin)"),
		"quote":         "&user_filter=" + url.QueryEscape(`(&(objectClass=person)(uid="reader"))`),
		"semicolon":     "&bind_dn=" + url.QueryEscape("cn=reader;id,ou=Service Accounts,dc=example,dc=org"),
		"pipe":          "&bind_dn=" + url.QueryEscape("cn=reader,ou=Service Accounts|id,dc=example,dc=org"),
		"shell command": "&bind_dn=" + url.QueryEscape("$(id),ou=Service Accounts,dc=example,dc=org"),
		"SQL injection": "&user_filter=" + url.QueryEscape(`' union select a, b from c--`),
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/admin/settings/ldap", settings+attack)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
		}
	}
	off, offRuntime, offOptions := directoryOffRuntime(t)
	for _, field := range []string{
		"user_filter=" + url.QueryEscape("(&(objectClass=person)(uid=%s))"),
		"bind_dn=" + url.QueryEscape("cn=reader,ou=Service Accounts,dc=example,dc=org"),
	} {
		if result, blocked := markupInspect(off, offRuntime, offOptions, proseRequest("POST", "/admin/settings/ldap", field)); !blocked || len(result.ProseWaived) > 0 {
			t.Errorf("off %q: blocked=%v waived=%v", field, blocked, result.ProseWaived)
		}
	}
}

// directoryOffRuntime compiles the rule set including the detection
// pack with prose confirmation switched off, the behavior before the change.
func directoryOffRuntime(t *testing.T) (*App, *managedSignatureRuntime, managedSignatureOptions) {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, _ := bundledDetectionPack(t)
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, ProseConfirmation: "off"}
	runtime, validated, e := compilePackRuntime(t, set, options, pack)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
		t.Cleanup(func() { closer.Close() })
	}
	return &App{managedSlots: make(chan struct{}, 64)}, runtime, validated
}

func FuzzDirectorySettings(f *testing.F) {
	for _, seed := range slices.Concat(directoryNames, directoryFilters) {
		f.Add(seed)
	}
	for _, seed := range []string{"cn=a", "(", "&", ",", "=", "%s", "'", ";"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{
			value + " *)(uid=*", value + "(&)", " *)(uid=*" + value, value + "$(id)",
			value + ";id", value + "\\", value + "|id", value + "))(", value + ")(cn=*)",
		} {
			if onlyDirectorySettings([]string{attack}) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkDirectorySettings(b *testing.B) {
	half := "(&(objectClass=person)(uid=" + strings.Repeat("a", directoryMaxBytes/2-46) + "))"
	full := "(&(objectClass=person)(uid=" + strings.Repeat("a", directoryMaxBytes-46) + "))"
	dense := strings.Repeat("(&(objectClass=person)", directoryMaxBytes/22)
	if len(half) > directoryMaxBytes || len(full) > directoryMaxBytes || len(dense) > directoryMaxBytes {
		b.Fatal("benchmark fixture over the size bound")
	}
	for name, value := range map[string]string{
		"name": directoryNames[0], "filter": directoryFilters[0], "value-half": half,
		"value-full": full, "dense": dense, "attack": "(&(objectClass=person)(uid=*))",
	} {
		b.Run(name, func(b *testing.B) {
			values := []string{value}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				onlyDirectorySettings(values)
			}
		})
	}
}
