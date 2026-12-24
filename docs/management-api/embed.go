// Package managementapi embeds the management API reference's area files.
// The files matching [0-9][0-9]-*.md in this directory are the single source
// of truth: one file per area, concatenated in numeric name order to form the
// contract the get_management_contract MCP tool serves (#404). The index
// (README.md) and any other non-numbered file are not part of the contract.
package managementapi

import "embed"

// AreaFiles holds the contract's area files, embedded at build time from
// this directory.
//
//go:embed [0-9][0-9]-*.md
var AreaFiles embed.FS
