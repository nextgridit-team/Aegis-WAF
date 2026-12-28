// Package community embeds the reviewed initial mitigation catalogue.
package community

import "embed"

// Files contains the shipped manifest and individual rules, not executable code.
//
//go:embed release-v5.json community-rules-v5.zip manifest.json
var Files embed.FS
