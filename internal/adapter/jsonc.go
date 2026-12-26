package adapter

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// StripJSONC converts JSON with Comments (// and /* */), UTF-8 BOM, CRLF line endings,
// and trailing commas into strict RFC 8259 JSON while preserving string literals
// (including URLs like "https://...") verbatim. Line counts are preserved accurately.
func StripJSONC(input string) string {
	// Strip UTF-8 BOM (\xEF\xBB\xBF) commonly written by Windows editors.
	input = strings.TrimPrefix(input, "\xef\xbb\xbf")
	// Normalize CRLF -> LF for consistent cross-platform parsing.
	input = strings.ReplaceAll(input, "\r\n", "\n")

	n := len(input)
	var out strings.Builder
	out.Grow(n)

	inString := false
	escaped := false

	for i := 0; i < n; i++ {
		ch := input[i]

		if inString {
			out.WriteByte(ch)
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inString = false
			}
			continue
		}

		if ch == '"' {
			inString = true
			out.WriteByte(ch)
			continue
		}

		// Single-line comment // ...
		if ch == '/' && i+1 < n && input[i+1] == '/' {
			i += 2
			for i < n && input[i] != '\n' {
				i++
			}
			if i < n && input[i] == '\n' {
				out.WriteByte('\n')
			}
			continue
		}

		// Block comment /* ... */
		if ch == '/' && i+1 < n && input[i+1] == '*' {
			i += 2
			closed := false
			for i+1 < n {
				if input[i] == '*' && input[i+1] == '/' {
					i++ // skip '/'
					closed = true
					break
				}
				if input[i] == '\n' {
					out.WriteByte('\n')
				}
				i++
			}
			if !closed {
				// Preserve unclosed block-comment marker so json.Unmarshal flags a real syntax error.
				out.WriteString("/*")
				break
			}
			continue
		}

		out.WriteByte(ch)
	}

	return stripTrailingCommas(out.String())
}

func stripTrailingCommas(s string) string {
	b := []byte(s)
	n := len(b)
	var out strings.Builder
	out.Grow(n)

	inString := false
	escaped := false

	for i := 0; i < n; i++ {
		ch := b[i]
		if inString {
			out.WriteByte(ch)
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inString = false
			}
			continue
		}
		if ch == '"' {
			inString = true
			out.WriteByte(ch)
			continue
		}
		if ch == ',' {
			j := i + 1
			for j < n && (b[j] == ' ' || b[j] == '\t' || b[j] == '\n' || b[j] == '\r') {
				j++
			}
			if j < n && (b[j] == '}' || b[j] == ']') {
				continue // omit trailing comma
			}
		}
		out.WriteByte(ch)
	}
	return out.String()
}

// ParseMCPServersJSONStrict parses MCP server maps from JSON/JSONC and returns an explicit
// parse error when the JSON document is malformed (preventing silent false-negatives).
func ParseMCPServersJSONStrict(raw string) (map[string]map[string]any, error) {
	cleaned := strings.TrimSpace(StripJSONC(raw))
	if cleaned == "" {
		return nil, fmt.Errorf("empty JSON configuration")
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(cleaned), &root); err != nil {
		return nil, err
	}
	for _, key := range []string{"mcpServers", "mcp_servers", "servers"} {
		if v, ok := root[key]; ok {
			if m, ok := v.(map[string]any); ok {
				out := make(map[string]map[string]any, len(m))
				for name, cfg := range m {
					if cfgMap, ok := cfg.(map[string]any); ok {
						out[name] = cfgMap
					}
				}
				return out, nil
			}
		}
	}
	return nil, nil
}

// CollectConfigWarnings validates every discovered JSON/JSONC agent or MCP configuration asset
// and returns structured ScanWarnings for malformed/half-edited files so Tricut never silently
// reports a misleading 100/100 score when a config failed to parse.
func CollectConfigWarnings(assets []model.Asset) []model.ScanWarning {
	seen := map[string]bool{}
	var warnings []model.ScanWarning
	for _, a := range assets {
		if a.Content == "" || a.Path == "" {
			continue
		}
		ext := strings.ToLower(filepath.Ext(a.Path))
		if ext != ".json" && ext != ".jsonc" {
			continue
		}
		if a.Kind != model.AssetConfig && a.Kind != model.AssetHook && a.Kind != model.AssetMCPServer && a.Kind != model.AssetContainer {
			continue
		}
		if seen[a.Path] {
			continue
		}
		seen[a.Path] = true
		cleaned := strings.TrimSpace(StripJSONC(a.Content))
		if cleaned == "" {
			continue
		}
		var probe any
		if err := json.Unmarshal([]byte(cleaned), &probe); err != nil {
			warnings = append(warnings, model.ScanWarning{
				Code:      "JSON_PARSE_ERROR",
				FilePath:  a.Path,
				Message:   fmt.Sprintf("Malformed JSON/JSONC config %s (%v) — MCP/hook definitions inside may be skipped; fix syntax to ensure complete audit coverage", filepath.Base(a.Path), err),
				MessageZH: fmt.Sprintf("配置文件 %s 存在 JSON/JSONC 语法错误（%v），其中部分 MCP/Hook 定义可能无法解析；请修复语法以确保完整审计覆盖", filepath.Base(a.Path), err),
			})
		}
	}
	return warnings
}
