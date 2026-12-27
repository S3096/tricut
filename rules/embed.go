package rules

import "embed"

// FS embeds all 72 built-in core Nuclei-style bilingual YAML detection rules into the single binary.
//
//go:embed cve/*.yaml mcp/*.yaml skills/*.yaml hardening/*.yaml docker/*.yaml agents/*.yaml cicd/*.yaml
var FS embed.FS
