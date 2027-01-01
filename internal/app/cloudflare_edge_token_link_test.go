package app

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func cloudflareTokenLinkPermissions(t *testing.T, link string) []cloudflareTokenTemplatePermission {
	t.Helper()
	parsed, e := url.Parse(link)
	if e != nil {
		t.Fatalf("token link %q: %v", link, e)
	}
	if parsed.Scheme != "https" || parsed.Host != "dash.cloudflare.com" || parsed.Path != "/profile/api-tokens" {
		t.Fatalf("token link base = %s", link)
	}
	var permissions []cloudflareTokenTemplatePermission
	if e = json.Unmarshal([]byte(parsed.Query().Get("permissionGroupKeys")), &permissions); e != nil {
		t.Fatalf("permissionGroupKeys %q: %v", parsed.Query().Get("permissionGroupKeys"), e)
	}
	return permissions
}

func TestCloudflareCreateTokenURLPrefillsDocumentedPermissions(t *testing.T) {
	t.Parallel()
	link := cloudflareCreateTokenURL(cloudflareRequiredPermissions)
	wantLink := "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22dns%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22zone_settings%22%2C%22type%22%3A%22edit%22%7D%5D&accountId=*&zoneId=all&name=Aegis"
	if link != wantLink {
		t.Fatalf("token link = %q, want %q", link, wantLink)
	}
	parsed, e := url.Parse(link)
	if e != nil {
		t.Fatal(e)
	}
	query := parsed.Query()
	if query.Get("accountId") != "*" || query.Get("zoneId") != "all" || query.Get("name") != "Aegis" {
		t.Fatalf("token link scope = %q", parsed.RawQuery)
	}
	got := cloudflareTokenLinkPermissions(t, link)
	want := []cloudflareTokenTemplatePermission{
		{Key: "zone", Type: "read"},
		{Key: "dns", Type: "read"},
		{Key: "zone_settings", Type: "edit"},
	}
	if len(got) != len(want) {
		t.Fatalf("pre-filled permissions = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("pre-filled permission %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestCloudflareCreateTokenURLLeavesUnsupportedPermissionsToTheForm(t *testing.T) {
	t.Parallel()
	got := cloudflareTokenLinkPermissions(t, cloudflareCreateTokenURL(cloudflareRequiredPermissions))
	for _, permission := range got {
		if strings.Contains(permission.Key, "waf") || strings.Contains(permission.Key, "filter") {
			t.Fatalf("token link pre-fills a permission Cloudflare's template does not accept: %+v", permission)
		}
		if permission.Type != "read" && permission.Type != "edit" {
			t.Fatalf("token link permission type = %q", permission.Type)
		}
	}
	plain := cloudflareCreateTokenURL([]cloudflarePermissionDef{{Key: "zone_waf_edit", Name: "Zone \u2192 Zone WAF \u2192 Edit"}})
	if plain != cloudflareConsoleLink {
		t.Fatalf("link with no pre-fillable permission = %q", plain)
	}
}

func TestCloudflareRequiredPermissionViewsMarkPrefilled(t *testing.T) {
	t.Parallel()
	views := cloudflareRequiredPermissionViews()
	want := map[string]bool{
		"zone_read":          true,
		"dns_read":           true,
		"zone_settings_edit": true,
		"zone_waf_edit":      false,
		"filter_lists_edit":  false,
	}
	if len(views) != len(want) {
		t.Fatalf("permission views = %d, want %d", len(views), len(want))
	}
	linked := map[string]bool{}
	for _, permission := range cloudflareTokenLinkPermissions(t, cloudflareCreateTokenURL(cloudflareRequiredPermissions)) {
		linked[permission.Key] = true
	}
	for _, view := range views {
		prefilled, ok := want[view.Key]
		if !ok || view.Prefilled != prefilled {
			t.Fatalf("permission %q prefilled = %t, want %t", view.Key, view.Prefilled, prefilled)
		}
		if view.Prefilled != linked[view.templateKey] {
			t.Fatalf("permission %q prefilled = %t but the token link carries key %q", view.Key, view.Prefilled, view.templateKey)
		}
	}
	raw, e := json.Marshal(views)
	if e != nil {
		t.Fatal(e)
	}
	if got := strings.Count(string(raw), `"prefilled":true`); got != 3 {
		t.Fatalf("prefilled true count = %d in %s", got, raw)
	}
	if got := strings.Count(string(raw), `"prefilled":false`); got != 2 {
		t.Fatalf("prefilled false count = %d in %s", got, raw)
	}
	views[0].Prefilled = false
	if !cloudflareRequiredPermissionViews()[0].Prefilled {
		t.Fatal("permission views share state with the required permission list")
	}
}

func TestCloudflareCheckReportUsesPrefilledTokenLink(t *testing.T) {
	t.Parallel()
	report, e := cloudflareCheck(context.Background(), cloudflareTestStub(), "token", cloudflareTestSites(), nil)
	if e != nil {
		t.Fatal(e)
	}
	if report.CreateTokenURL != cloudflareCreateTokenURL(cloudflareRequiredPermissions) {
		t.Fatalf("report token link = %q", report.CreateTokenURL)
	}
}
