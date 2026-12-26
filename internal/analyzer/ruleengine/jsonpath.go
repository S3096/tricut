package ruleengine

import (
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/S3096/tricut/internal/adapter"
)

// evalJSONPath evaluates a lightweight JSONPath subset over pre-parsed JSON root:
//   - "$.hooks.*.command"
//   - "$.enableAllProjectMcpServers"
//   - "$.mcpServers.*.args[*]"
//   - "$.gateway.host"
func evalJSONPath(rawJSON string, expr string) ([]any, bool) {
	root, ok := parseJSONRoot(rawJSON)
	if !ok {
		return nil, false
	}
	return evalPathOnRoot(root, expr)
}

func parseJSONRoot(rawJSON string) (any, bool) {
	noBOM := strings.TrimPrefix(rawJSON, "\xef\xbb\xbf")
	trimmed := strings.TrimSpace(noBOM)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[' && !strings.HasPrefix(trimmed, "//") && !strings.HasPrefix(trimmed, "/*")) {
		return nil, false
	}
	var root any
	if err := json.Unmarshal([]byte(adapter.StripJSONC(noBOM)), &root); err != nil {
		return nil, false
	}
	return root, true
}

func parseYAMLRoot(rawYAML string) (any, bool) {
	if strings.TrimSpace(rawYAML) == "" {
		return nil, false
	}
	var root any
	if err := yaml.Unmarshal([]byte(rawYAML), &root); err != nil {
		return nil, false
	}
	return root, true
}

func evalPathOnRoot(root any, expr string) ([]any, bool) {
	expr = strings.TrimSpace(expr)
	expr = strings.TrimPrefix(expr, "$")
	expr = strings.TrimPrefix(expr, ".")
	if expr == "" {
		return []any{root}, true
	}

	tokens := splitJSONPath(expr)
	current := []any{root}

	for _, tok := range tokens {
		var next []any
		expandArray := false
		key := tok
		if strings.HasSuffix(tok, "[*]") {
			expandArray = true
			key = strings.TrimSuffix(tok, "[*]")
		}

		for _, node := range current {
			if key == "*" {
				switch v := node.(type) {
				case map[string]any:
					for _, child := range v {
						next = append(next, child)
					}
				case []any:
					next = append(next, v...)
				}
				continue
			}

			if key != "" {
				m, ok := node.(map[string]any)
				if !ok {
					continue
				}
				child, exists := m[key]
				if !exists {
					continue
				}
				if expandArray {
					if arr, ok := child.([]any); ok {
						next = append(next, arr...)
					}
				} else {
					next = append(next, child)
				}
			} else if expandArray {
				if arr, ok := node.([]any); ok {
					next = append(next, arr...)
				}
			}
		}
		current = next
		if len(current) == 0 {
			return nil, false
		}
	}

	return current, len(current) > 0
}

func splitJSONPath(expr string) []string {
	parts := strings.Split(expr, ".")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func valueToString(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case bool:
		if val {
			return "true"
		}
		return "false"
	case int:
		return fmt.Sprintf("%d", val)
	case float64:
		return fmt.Sprintf("%g", val)
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return fmt.Sprintf("%v", val)
		}
		return string(b)
	}
}
