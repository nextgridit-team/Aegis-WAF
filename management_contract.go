// Package aegis embeds repository-level assets the server serves at runtime.
// It exists so the management API contract's area files live exactly once, in
// docs/management-api/, instead of being copied into the Go tree (#404).
package aegis

import "embed"

// ManagementAPIAreaFiles holds the management API contract's area files. The
// files matching [0-9][0-9]-*.md under docs/management-api/ are the single
// source of truth: one file per area, concatenated in numeric name order to
// form the contract the get_management_contract MCP tool serves. The index
// (README.md) and any other non-numbered file are not part of the contract.
//
//go:embed docs/management-api/[0-9][0-9]-*.md
var ManagementAPIAreaFiles embed.FS

// ManagementAPIAreaDir is the directory prefix of the embedded area files.
const ManagementAPIAreaDir = "docs/management-api"
