// Package rules embeds the built-in code rules, language definitions and list
// of cryptography libraries.
package rules

import "embed"

// FS holds the built-in YAML files.
//
//go:embed *.yaml
var FS embed.FS
