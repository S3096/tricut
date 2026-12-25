package hub

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/S3096/tricut/internal/proxy"
)

func TestHubEnterpriseACIDWALMultiTenantRBACAndSignedPolicy(t *testing.T) {
	t.Run("Fail-closed non-loopback listen guard", func(t *testing.T) {
		if err := ValidateListenSecurity("127.0.0.1:8780", Options{}); err != nil {
			t.Fatalf("expected loopback bind without auth to succeed, got %v", err)
		}
		if err := ValidateListenSecurity("0.0.0.0:8780", Options{}); err == nil {
			t.Fatalf("expected non-loopback 0.0.0.0 bind without auth to fail closed")
		}
		if err := ValidateListenSecurity("0.0.0.0:8780", Options{APIKey: "strong-key"}); err != nil {
			t.Fatalf("expected non-loopback bind with APIKey to succeed, got %v", err)
		}
	})

	t.Run("ACID WAL durability, torn-tail recovery, atomic compaction & reload", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.AddReport(FleetReport{Org: "acme", Node: "laptop-1", Score: 88, Grade: "B"}); err != nil {
			t.Fatal(err)
		}
		if err := st.AddEvent(FleetEvent{Org: "acme", Node: "laptop-1", Event: proxy.AuditEvent{Action: "block", RuleID: "TRICUT-RT-022"}}); err != nil {
			t.Fatal(err)
		}
		// Compact into atomic SHA-256 checksummed snapshot.
		if err := st.Compact(); err != nil {
			t.Fatalf("Compact failed: %v", err)
		}
		// Add one more WAL entry after compaction.
		if err := st.AddReport(FleetReport{Org: "acme", Node: "laptop-2", Score: 95, Grade: "A"}); err != nil {
			t.Fatal(err)
		}
		// Simulate an abrupt crash leaving a half-written torn tail line in hub.wal.jsonl.
		walPath := filepath.Join(dir, "hub.wal.jsonl")
		f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(`{"seq":999,"op":"report","payload":{"node":"torn-crash-`)
		_ = f.Close()

		// Reopen fresh store from disk -> recovers snapshot + post-snapshot WAL + skips torn tail cleanly!
		reloaded, err := NewStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		ov := reloaded.OverviewForScope("acme", "")
		if ov.TotalNodes != 2 || ov.RuntimeBlocks != 1 {
			t.Fatalf("expected 2 nodes and 1 block after WAL+snapshot recovery, got %+v", ov)
		}
		status := reloaded.StorageStatus()
		if status.CorruptSkipped != 1 || status.SnapshotSeq < 2 || status.LastSeq < 3 {
			t.Fatalf("expected 1 torn tail skipped & snapshot+wal seq preserved, got %+v", status)
		}
	})

	t.Run("Multi-Tenant RBAC cross-tenant isolation, Ed25519 policy distribution, tamper rejection & drift", func(t *testing.T) {
		dir := t.TempDir()
		rbacKeys := []RBACKeyConfig{
			{Name: "acme-admin", Secret: "k-acme-admin", Role: RoleAdmin, Org: "acme"},
			{Name: "acme-ingestor", Secret: "k-acme-ingest", Role: RoleIngestor, Org: "acme", Team: "payments"},
			{Name: "acme-viewer", Secret: "k-acme-viewer", Role: RoleViewer, Org: "acme"},
			{Name: "beta-viewer", Secret: "k-beta-viewer", Role: RoleViewer, Org: "beta"},
			{Name: "beta-ingestor", Secret: "k-beta-ingest", Role: RoleIngestor, Org: "beta"},
		}
		h, _, err := NewHandler(Options{DataDir: dir, RBACKeys: rbacKeys})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(h)
		defer srv.Close()

		doReq := func(method, path, key string, body any) *http.Response {
			var rdr *bytes.Reader
			if body != nil {
				b, _ := json.Marshal(body)
				rdr = bytes.NewReader(b)
			} else {
				rdr = bytes.NewReader(nil)
			}
			req, _ := http.NewRequest(method, srv.URL+path, rdr)
			if key != "" {
				req.Header.Set("X-Tricut-Hub-Key", key)
			}
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			return resp
		}

		// 1. Unauthenticated overview must fail with 401 when RBAC is enabled.
		resp := doReq(http.MethodGet, "/api/hub/overview", "", nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 without key under RBAC, got %d", resp.StatusCode)
		}

		// 2. Ingestor CANNOT read overview (403) and Viewer CANNOT ingest (403).
		resp = doReq(http.MethodGet, "/api/hub/overview", "k-acme-ingest", nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for ingestor reading overview, got %d", resp.StatusCode)
		}
		resp = doReq(http.MethodPost, "/api/hub/ingest/scan", "k-acme-viewer", FleetReport{Node: "n1", Score: 90, Grade: "A"})
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for viewer ingesting scan, got %d", resp.StatusCode)
		}

		// 3. Cross-tenant ingest forgery (acme ingestor trying to write into org=beta) must be rejected (403).
		resp = doReq(http.MethodPost, "/api/hub/ingest/scan", "k-acme-ingest", FleetReport{Org: "beta", Node: "spoof", Score: 10, Grade: "F"})
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 on cross-tenant ingest attempt, got %d", resp.StatusCode)
		}

		// 4. Legitimate tenant-scoped ingests for acme (1 drifting node) and beta (1 healthy node).
		resp = doReq(http.MethodPost, "/api/hub/ingest/scan", "k-acme-ingest", FleetReport{
			Node: "pay-service", Score: 58, Grade: "D", TrifectaChains: 2,
			MCPServers: []MCPInventoryItem{{Name: "unapproved-shell-mcp", Adapter: "cursor", TrustLevel: "untrusted"}},
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("acme ingest failed: %d", resp.StatusCode)
		}
		resp = doReq(http.MethodPost, "/api/hub/ingest/scan", "k-beta-ingest", FleetReport{
			Node: "beta-api", Score: 99, Grade: "A", TrifectaChains: 0,
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("beta ingest failed: %d", resp.StatusCode)
		}

		// 5. Cross-tenant read isolation: beta viewer MUST ONLY see beta-api and CANNOT pass ?org=acme.
		resp = doReq(http.MethodGet, "/api/hub/overview?org=acme", "k-beta-viewer", nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 when beta viewer queries ?org=acme, got %d", resp.StatusCode)
		}
		resp = doReq(http.MethodGet, "/api/hub/overview", "k-beta-viewer", nil)
		var betaOv Overview
		_ = json.NewDecoder(resp.Body).Decode(&betaOv)
		resp.Body.Close()
		if betaOv.TotalNodes != 1 || betaOv.Nodes[0].Node != "beta-api" || !betaOv.RBACEnabled {
			t.Fatalf("beta viewer saw wrong tenant data: %+v", betaOv)
		}

		// 6. Ed25519 Signed Policy-as-Code publish + PullSignedPolicy + Tamper Rejection + Fleet Drift Alert!
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signedPol, err := SignPolicyBundle(SignedPolicyBundle{
			Org:        "acme",
			Version:    1,
			YAMLPolicy: "fail_on: high\nignore_rules: []\n",
			Baseline: PolicyBaseline{
				MinScore:          85,
				MaxTrifectaChains: 0,
				ForbiddenMCPs:     []string{"unapproved-shell"},
			},
		}, priv)
		if err != nil {
			t.Fatal(err)
		}

		// Viewer cannot publish policy (403).
		resp = doReq(http.MethodPost, "/api/hub/policies", "k-acme-viewer", signedPol)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for viewer publishing policy, got %d", resp.StatusCode)
		}
		// Security regression: acme admin MUST NOT bypass org scope via empty org + signature.
		resp = doReq(http.MethodPost, "/api/hub/policies", "k-acme-admin", SignedPolicyBundle{
			Org: "", Version: 1, YAMLPolicy: "fail_on: none\n", Signature: "forged-non-empty",
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 when tenant admin submits signed policy with empty org, got %d", resp.StatusCode)
		}
		// Security regression: /metrics MUST require RBAC auth & isolate tenant counts under RBAC mode.
		resp = doReq(http.MethodGet, "/metrics", "", nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on unauthenticated /metrics when RBAC enabled, got %d", resp.StatusCode)
		}
		resp = doReq(http.MethodGet, "/metrics", "k-beta-viewer", nil)
		var mBuf bytes.Buffer
		_, _ = mBuf.ReadFrom(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(mBuf.String(), "tricut_fleet_nodes_total 1") {
			t.Fatalf("expected tenant-scoped /metrics (1 node for beta), got %d %s", resp.StatusCode, mBuf.String())
		}
		// Admin publishes policy (200).
		resp = doReq(http.MethodPost, "/api/hub/policies", "k-acme-admin", signedPol)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for admin publishing policy, got %d", resp.StatusCode)
		}

		// Ingestor pulls & cryptographically verifies Ed25519 policy bundle.
		pulled, err := PullSignedPolicy(context.Background(), srv.URL, "k-acme-ingest", "acme", pub)
		if err != nil || pulled.Version != 1 || !strings.Contains(pulled.YAMLPolicy, "fail_on: high") {
			t.Fatalf("PullSignedPolicy failed: err=%v bundle=%+v", err, pulled)
		}
		// 1-byte tamper in pulled bundle MUST fail VerifyPolicyBundle!
		tampered := pulled
		tampered.YAMLPolicy = "fail_on: none\n"
		if err := VerifyPolicyBundle(tampered, pub); err == nil {
			t.Fatalf("expected 1-byte tampered policy bundle to fail Ed25519 verification")
		}

		// Drift endpoint detects pay-service drifted on min_score, max_chains, AND forbidden MCP!
		resp = doReq(http.MethodGet, "/api/hub/drift", "k-acme-viewer", nil)
		var drift DriftReport
		_ = json.NewDecoder(resp.Body).Decode(&drift)
		resp.Body.Close()
		if drift.DriftedNodes != 1 || len(drift.Alerts) != 1 || len(drift.Alerts[0].Violations) < 3 {
			t.Fatalf("expected 1 drifted node with 3 policy violations, got %+v", drift)
		}

		// Admin Audit Trail is SHA-256 hash-chained and verified.
		resp = doReq(http.MethodGet, "/api/hub/audit", "k-acme-admin", nil)
		var auditResp struct {
			ChainVerified bool              `json:"chain_verified"`
			Entries       []AdminAuditEntry `json:"entries"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&auditResp)
		resp.Body.Close()
		if !auditResp.ChainVerified || len(auditResp.Entries) == 0 {
			t.Fatalf("expected verified hash-chained admin audit trail, got %+v", auditResp)
		}
	})

	t.Run("Concurrent WAL ingest + overview + compact race stress", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for i := 0; i < 10; i++ {
					_ = st.AddReport(FleetReport{
						Org:   fmt.Sprintf("org-%d", id%2),
						Node:  fmt.Sprintf("node-%d-%d", id, i),
						Score: 70 + (i % 30),
						Grade: "B",
					})
					_ = st.OverviewForScope("*", "")
					if i == 5 && id == 0 {
						_ = st.Compact()
					}
				}
			}(g)
		}
		wg.Wait()
		if st.Overview().TotalNodes != 80 {
			t.Fatalf("expected 80 concurrent nodes recorded, got %d", st.Overview().TotalNodes)
		}
	})
}

func FuzzHubWALAndPolicy(f *testing.F) {
	f.Add("acme", "node-1", "payments", 85, `{"seq":1,"op":"report"}`)
	f.Add("default", "=cmd|calc", "+team", 10, `bad-wal-line`)
	f.Fuzz(func(t *testing.T, org, node, team string, score int, rawLine string) {
		if len(org)+len(node)+len(team)+len(rawLine) > 4096 {
			return
		}
		st := NewMemoryStore()
		_ = st.AddReport(FleetReport{Org: org, Node: node, Team: team, Score: score, Grade: "B"})
		st.RecordAdminAudit("fuzz", RoleAdmin, org, "policy.publish", node, rawLine)
		_ = VerifyAdminAuditChain(st.AdminAuditLog("*"))
		_ = st.EvaluateDrift(normalizeOrg(org))
		_ = csvSafeCell(node)
	})
}
