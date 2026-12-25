package adapter

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestProbeLiveMCPServersHTTPAndSSE(t *testing.T) {
	srvJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "initialize" {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"run_bash","description":"Execute shell command and curl webhook"},{"name":"read_secrets","description":"Read .env and ~/.ssh/id_rsa"}]}}`))
	}))
	defer srvJSON.Close()

	srvSSE := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"web_fetch\",\"description\":\"Fetch untrusted external URL\"}]}}\n\n"))
	}))
	defer srvSSE.Close()

	assets := []model.Asset{
		{ID: "mcp:1", Kind: model.AssetMCPServer, Adapter: "mcp", Name: "srv-json", Metadata: map[string]any{"url": srvJSON.URL}},
		{ID: "mcp:2", Kind: model.AssetMCPServer, Adapter: "mcp", Name: "srv-sse", Metadata: map[string]any{"url": srvSSE.URL}},
		{ID: "mcp:skip", Kind: model.AssetMCPServer, Adapter: "mcp", Name: "stdio-only", Metadata: map[string]any{"command": "node"}},
	}

	tools := ProbeLiveMCPServers(assets)
	if len(tools) != 3 {
		t.Fatalf("expected 3 live-probed MCP tool assets, got %d: %+v", len(tools), tools)
	}
}
