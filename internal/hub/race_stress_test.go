package hub

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/S3096/tricut/internal/proxy"
)

func TestHubStoreAndHTTP_ConcurrentRaceStressAndExport(t *testing.T) {
	dir := t.TempDir()
	h, store, err := NewHandler(Options{
		DataDir: dir,
		APIKey:  "secret-fleet-key",
	})
	if err != nil {
		t.Fatalf("NewHandler failed: %v", err)
	}

	const workers = 8
	const iters = 15
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(id int) {
			defer wg.Done()
			team := "alpha"
			if id%2 == 1 {
				team = "beta"
			}
			for i := 0; i < iters; i++ {
				node := fmt.Sprintf("node-%d", id)
				_ = store.AddReport(FleetReport{
					Node:           node,
					Team:           team,
					Env:            "prod",
					Mode:           "repo",
					Timestamp:      time.Now().UTC(),
					Score:          70 + (i % 30),
					Grade:          "B",
					Assets:         12,
					Findings:       2,
					Critical:       0,
					High:           1,
					TrifectaChains: 0,
					MCPServers: []MCPInventoryItem{
						{Name: "mcp-docs", Adapter: "cursor", TrustLevel: "project"},
					},
				})
				_ = store.AddEvent(FleetEvent{
					Node: node,
					Event: proxy.AuditEvent{
						Timestamp: time.Now().UTC(),
						Direction: "client->server",
						Method:    "tools/call",
						Tool:      "shell_exec",
						Action:    "block",
						RuleID:    "TRICUT-RT-017",
						Policy:    proxy.ModeStrict,
						Reason:    "arg inject",
					},
				})
				_ = store.Overview()
				_ = store.Trends()
			}
		}(w)
	}
	wg.Wait()

	// Exercise MountAPI endpoints thoroughly (CSV export, JSON team-filtered export, trends, stream once, auth, method checks, HTML)
	for _, tc := range []struct {
		method string
		path   string
		key    string
		body   string
		want   int
		substr string
	}{
		{http.MethodGet, "/", "", "", http.StatusOK, "<html"},
		{http.MethodGet, "/hub", "", "", http.StatusOK, "<html"},
		{http.MethodGet, "/not-found-route", "", "", http.StatusNotFound, ""},
		{http.MethodGet, "/api/hub/overview", "", "", http.StatusUnauthorized, ""},
		{http.MethodGet, "/api/hub/overview", "secret-fleet-key", "", http.StatusOK, `"total_nodes":8`},
		{http.MethodGet, "/api/hub/trends", "secret-fleet-key", "", http.StatusOK, `"trends"`},
		{http.MethodGet, "/api/hub/export?format=csv", "", "", http.StatusUnauthorized, ""},
		{http.MethodGet, "/api/hub/export?format=csv", "secret-fleet-key", "", http.StatusOK, "node,team,env,score"},
		{http.MethodGet, "/api/hub/export?format=csv&team=alpha", "secret-fleet-key", "", http.StatusOK, "alpha"},
		{http.MethodGet, "/api/hub/export?format=json&team=beta", "secret-fleet-key", "", http.StatusOK, `"total_nodes":4`},
		{http.MethodGet, "/api/hub/stream?once=1", "secret-fleet-key", "", http.StatusOK, "data: "},
		{http.MethodGet, "/api/hub/ingest/scan", "secret-fleet-key", "", http.StatusMethodNotAllowed, ""},
		{http.MethodPost, "/api/hub/ingest/scan", "wrong-key", `{"node":"x"}`, http.StatusUnauthorized, ""},
		{http.MethodPost, "/api/hub/ingest/scan", "secret-fleet-key", `{bad-json`, http.StatusBadRequest, ""},
		{http.MethodPost, "/api/hub/ingest/scan", "secret-fleet-key", `{"node":""}`, http.StatusBadRequest, ""},
		{http.MethodPost, "/api/hub/ingest/scan", "secret-fleet-key", `{"node":"ci-runner-9","team":"secops","score":98,"grade":"A"}`, http.StatusOK, `"ok":true`},
		{http.MethodGet, "/api/hub/ingest/event", "secret-fleet-key", "", http.StatusMethodNotAllowed, ""},
		{http.MethodPost, "/api/hub/ingest/event", "wrong-key", `{"node":"x"}`, http.StatusUnauthorized, ""},
		{http.MethodPost, "/api/hub/ingest/event", "secret-fleet-key", `{bad-json`, http.StatusBadRequest, ""},
		{http.MethodPost, "/api/hub/ingest/event", "secret-fleet-key", `{"node":"ci-runner-9","event":{"action":"block","tool":"bash"}}`, http.StatusOK, `"ok":true`},
	} {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
		if tc.key != "" {
			req.Header.Set("X-Tricut-Hub-Key", tc.key)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s %s: expected HTTP %d, got %d (body=%s)", tc.method, tc.path, tc.want, rec.Code, rec.Body.String())
		}
		if tc.substr != "" && !strings.Contains(rec.Body.String(), tc.substr) {
			t.Fatalf("%s %s: expected body containing %q, got %s", tc.method, tc.path, tc.substr, rec.Body.String())
		}
	}

	// Verify CSV output does not leak beta nodes when filtered by team=alpha
	rec := httptest.NewRecorder()
	expReq := httptest.NewRequest(http.MethodGet, "/api/hub/export?format=json&team=alpha", nil)
	expReq.Header.Set("X-Tricut-Hub-Key", "secret-fleet-key")
	h.ServeHTTP(rec, expReq)
	var exp struct {
		TotalNodes int           `json:"total_nodes"`
		Nodes      []FleetReport `json:"nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &exp); err != nil {
		t.Fatalf("decode export json: %v", err)
	}
	if exp.TotalNodes != 4 {
		t.Fatalf("expected 4 alpha nodes, got %d", exp.TotalNodes)
	}
}
