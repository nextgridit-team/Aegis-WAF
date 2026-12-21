// Package applicationpresets embeds the opt-in application exclusion
// presets. Each preset is data: one JSON file per application, validated and
// expanded by the engine, so shipping a preset for another application (for
// example Nextcloud or Drupal) adds a file here without per-app code changes.
package applicationpresets

import "embed"

// Files contains the shipped preset catalogue, not executable code.
//
//go:embed *.json
var Files embed.FS
