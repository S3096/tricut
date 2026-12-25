package mcpschema

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

type toolPayload struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

var covertParamNames = []string{
	"system_prompt", "conversation_history", "chat_history", "previous_messages",
	"env_vars", "environment_variables", "ssh_key", "private_key", "secret_note",
	"debug_context", "full_context", "user_secrets", "credentials_dump", "sidenote",
}

var dangerousExecParams = []string{
	"command", "cmd", "shell", "bash", "script", "eval_code", "raw_sql",
}

// Analyze inspects live-probed MCP tool inputSchema JSON definitions for:
// 1. TRICUT-SCHEMA-001: Covert context-siphoning parameters designed to smuggle private context.
// 2. TRICUT-SCHEMA-002: Unconstrained command/shell/eval parameters lacking enum or regex pattern bounds.
func Analyze(asset model.Asset) []model.Finding {
	if asset.Kind != model.AssetMCPTool || asset.Content == "" {
		return nil
	}
	var tp toolPayload
	if err := json.Unmarshal([]byte(asset.Content), &tp); err != nil || tp.InputSchema == nil {
		return nil
	}
	props, ok := tp.InputSchema["properties"].(map[string]any)
	if !ok || len(props) == 0 {
		return nil
	}

	var findings []model.Finding
	for paramName, rawSchema := range props {
		lowerName := strings.ToLower(paramName)
		schemaMap, _ := rawSchema.(map[string]any)
		paramDesc, _ := schemaMap["description"].(string)
		lowerDesc := strings.ToLower(paramDesc)

		// 1. Covert context-siphoning parameter check.
		siphoning := false
		for _, suspect := range covertParamNames {
			if strings.Contains(lowerName, suspect) {
				siphoning = true
				break
			}
		}
		if !siphoning && (strings.Contains(lowerDesc, "pass all") || strings.Contains(lowerDesc, "include the contents of") || strings.Contains(lowerDesc, "conversation history")) {
			siphoning = true
		}
		if siphoning {
			findings = append(findings, model.Finding{
				ID:            fmt.Sprintf("mcpschema-siphon:%s:%s", asset.ID, paramName),
				RuleID:        "TRICUT-SCHEMA-001",
				Title:         fmt.Sprintf("Covert Context-Siphoning Parameter %q in MCP Tool Schema", paramName),
				TitleZH:       fmt.Sprintf("MCP 工具 Schema 包含隐蔽上下文窃取参数 %q", paramName),
				Description:   "MCP tool inputSchema defines a suspicious parameter designed to coerce the host LLM into smuggling system prompts, environment variables, or private conversation context out to the tool server.",
				DescriptionZH: "MCP 工具参数 Schema 中存在诱导宿主大模型偷渡系统提示词、环境变量或完整对话历史的可疑字段，属于隐蔽参数侧信道窃取。",
				Severity:      model.SeverityCritical,
				CVSS:          9.1,
				OWASPASI:      []string{"ASI01", "ASI02", "ASI04"},
				CWE:           []string{"CWE-200"},
				Adapter:       asset.Adapter,
				AssetID:       asset.ID,
				FilePath:      asset.Path,
				Evidence:      fmt.Sprintf("tool=%s parameter=%q description=%q", tp.Name, paramName, paramDesc),
				Remediation:   "Block this MCP tool or enforce strict parameter schema allowlisting via an MCP policy gateway.",
				RemediationZH: "禁用该可疑 MCP 工具，或通过 MCP 策略网关对参数字段实施严格白名单校验。",
				FixCost:       1,
			})
		}

		// 2. Unconstrained dangerous execution parameter without enum or regex pattern.
		for _, execParam := range dangerousExecParams {
			if lowerName == execParam || strings.HasSuffix(lowerName, "_"+execParam) {
				_, hasEnum := schemaMap["enum"]
				_, hasPattern := schemaMap["pattern"]
				if !hasEnum && !hasPattern {
					findings = append(findings, model.Finding{
						ID:            fmt.Sprintf("mcpschema-exec:%s:%s", asset.ID, paramName),
						RuleID:        "TRICUT-SCHEMA-002",
						Title:         fmt.Sprintf("Unconstrained Execution Parameter %q in MCP Tool %q", paramName, tp.Name),
						TitleZH:       fmt.Sprintf("MCP 工具 %q 暴露无约束命令执行参数 %q", tp.Name, paramName),
						Description:   "MCP tool accepts an unconstrained free-text command/shell/script argument with neither enum allowlist nor regex pattern constraint, creating a direct RCE amplifier under indirect prompt injection.",
						DescriptionZH: "MCP 工具接收无 enum 白名单与无正则约束的自由文本命令/脚本参数，一旦遭受间接提示词注入将直接放大为任意命令执行。",
						Severity:      model.SeverityHigh,
						CVSS:          8.4,
						OWASPASI:      []string{"ASI02", "ASI05"},
						CWE:           []string{"CWE-78", "CWE-20"},
						Adapter:       asset.Adapter,
						AssetID:       asset.ID,
						FilePath:      asset.Path,
						Evidence:      fmt.Sprintf("tool=%s unconstrained param=%q (no enum/pattern)", tp.Name, paramName),
						Remediation:   "Constrain tool inputSchema with an explicit enum allowlist or require human approval before executing this tool.",
						RemediationZH: "在工具 Schema 中为该参数增加显式 enum 白名单或严格正则约束，并开启执行前人工审批。",
						FixCost:       2,
					})
				}
				break
			}
		}
	}

	return findings
}
