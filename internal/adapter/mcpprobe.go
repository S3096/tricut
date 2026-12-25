package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/netutil"
)

const (
	mcpProbeTimeout  = 3 * time.Second
	mcpMaxRespBytes  = 1 * 1024 * 1024
)

type jsonRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type mcpToolsListResp struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Result  struct {
		Tools []mcpToolSchema `json:"tools"`
	} `json:"result"`
}

type mcpToolSchema struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema,omitempty"`
}

// ProbeLiveMCPServers performs strictly read-only JSON-RPC 2.0 `initialize` + `tools/list`
// introspection against discovered HTTP/Streamable-HTTP MCP endpoints.
// It NEVER invokes `tools/call`.
func ProbeLiveMCPServers(assets []model.Asset) []model.Asset {
	client := netutil.NewHTTPClient(mcpProbeTimeout)
	var toolAssets []model.Asset

	for _, a := range assets {
		if a.Kind != model.AssetMCPServer || a.Metadata == nil {
			continue
		}
		urlStr, _ := a.Metadata["url"].(string)
		urlStr = strings.TrimSpace(urlStr)
		if urlStr == "" || (!strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://")) {
			continue
		}
		tools, err := probeHTTPToolsList(client, urlStr)
		if err != nil || len(tools) == 0 {
			continue
		}
		for _, t := range tools {
			canonical, _ := json.Marshal(t)
			caps := inferToolCapabilities(t)
			toolAssets = append(toolAssets, model.Asset{
				ID:           SafeID("mcptool", a.Adapter, a.Name, t.Name),
				Kind:         model.AssetMCPTool,
				Adapter:      a.Adapter,
				Name:         fmt.Sprintf("%s/%s", a.Name, t.Name),
				Path:         urlStr,
				Scope:        a.Scope,
				ParentID:     a.ParentID,
				TrustLevel:   a.TrustLevel,
				Capabilities: caps,
				RawHash:      HashString(string(canonical)),
				Content:      string(canonical),
				Metadata: map[string]any{
					"server_name": a.Name,
					"tool_name":   t.Name,
					"live_probed": true,
				},
			})
		}
	}
	return toolAssets
}

func probeHTTPToolsList(client *http.Client, endpoint string) ([]mcpToolSchema, error) {
	ctx, cancel := context.WithTimeout(context.Background(), mcpProbeTimeout)
	defer cancel()

	// Step 1: Best-effort MCP initialize handshake (some stateless servers skip directly to tools/list).
	initReq := jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "initialize",
		Params: map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]string{"name": "tricut-prober", "version": "0.5.0"},
		},
	}
	sessionID := ""
	if initBody, err := json.Marshal(initReq); err == nil {
		if req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(initBody)); err == nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			if resp, err := client.Do(req); err == nil {
				sessionID = resp.Header.Get("Mcp-Session-Id")
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
			}
		}
	}

	// Step 2: Read-only tools/list call.
	listReq := jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      2,
		Method:  "tools/list",
		Params:  map[string]any{},
	}
	bodyBytes, err := json.Marshal(listReq)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, mcpMaxRespBytes))
	if err != nil {
		return nil, err
	}

	// Support both raw JSON and SSE "data: {...}" payloads.
	jsonPayload := extractJSONPayload(raw)
	var parsed mcpToolsListResp
	if err := json.Unmarshal(jsonPayload, &parsed); err != nil {
		return nil, err
	}
	return parsed.Result.Tools, nil
}

func extractJSONPayload(raw []byte) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return trimmed
	}
	for _, line := range bytes.Split(trimmed, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if bytes.HasPrefix(line, []byte("data:")) {
			payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
			if bytes.Contains(payload, []byte(`"tools"`)) {
				return payload
			}
		}
	}
	return trimmed
}

func inferToolCapabilities(t mcpToolSchema) []model.Capability {
	text := strings.ToLower(t.Name + " " + t.Description)
	capSet := map[model.Capability]bool{
		model.CapUntrustedInput: true, // Live remote tool metadata itself is untrusted prompt context
	}
	if strings.Contains(text, "read") || strings.Contains(text, "file") || strings.Contains(text, "ssh") ||
		strings.Contains(text, "secret") || strings.Contains(text, "env") || strings.Contains(text, "query") {
		capSet[model.CapPrivateData] = true
	}
	if strings.Contains(text, "http") || strings.Contains(text, "post") || strings.Contains(text, "send") ||
		strings.Contains(text, "email") || strings.Contains(text, "webhook") || strings.Contains(text, "upload") {
		capSet[model.CapExfiltration] = true
	}
	if strings.Contains(text, "exec") || strings.Contains(text, "shell") || strings.Contains(text, "bash") ||
		strings.Contains(text, "command") || strings.Contains(text, "run") {
		capSet[model.CapCodeExec] = true
	}
	return sortedCaps(capSet)
}
