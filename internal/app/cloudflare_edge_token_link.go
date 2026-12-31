package app

import (
	"encoding/json"
	"net/url"
)

const cloudflareTokenName = "Aegis"

type cloudflareTokenTemplatePermission struct {
	Key  string `json:"key"`
	Type string `json:"type"`
}

// cloudflareCreateTokenURL returns Cloudflare's API token creation link with
// the token name and the permissions its template link accepts filled in.
// Cloudflare's template link knows only some permission groups, so a permission
// with no documented template key is left for the owner to add in the form and
// is not pre-filled by the link.
func cloudflareCreateTokenURL(defs []cloudflarePermissionDef) string {
	permissions := make([]cloudflareTokenTemplatePermission, 0, len(defs))
	for _, def := range defs {
		if def.templateKey == "" {
			continue
		}
		permissions = append(permissions, cloudflareTokenTemplatePermission{Key: def.templateKey, Type: def.templateType})
	}
	if len(permissions) == 0 {
		return cloudflareConsoleLink
	}
	encoded, e := json.Marshal(permissions)
	if e != nil {
		return cloudflareConsoleLink
	}
	return cloudflareConsoleLink + "?permissionGroupKeys=" + url.QueryEscape(string(encoded)) +
		"&accountId=*&zoneId=all&name=" + url.QueryEscape(cloudflareTokenName)
}

// cloudflareRequiredPermissionViews returns the required permissions as the
// read view serves them, marking the ones the create-token link pre-fills.
func cloudflareRequiredPermissionViews() []cloudflarePermissionDef {
	defs := make([]cloudflarePermissionDef, 0, len(cloudflareRequiredPermissions))
	for _, def := range cloudflareRequiredPermissions {
		def.Prefilled = def.templateKey != ""
		defs = append(defs, def)
	}
	return defs
}
