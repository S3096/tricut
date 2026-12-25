package proxy

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAndApplyPolicyFileRuntimeEnforcement(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "project")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	polPath := filepath.Join(tmp, "policy.yaml")
	polYAML := `version: "1.1"
generated_for: ` + ws + `
enforcement_mode: strict
cross_call_taint_guard: true
allowed_workspaces:
  - ` + ws + `
allowed_tools:
  - read_file
  - search_docs
  - fetch_docs
denied_tools:
  - run_shell
allowed_domains:
  - docs.example.com
allowed_recipients:
  - "@acme.com"
`
	if err := os.WriteFile(polPath, []byte(polYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	pf, err := LoadPolicyFile(polPath)
	if err != nil {
		t.Fatalf("LoadPolicyFile failed: %v", err)
	}
	var auditBuf bytes.Buffer
	cfg := Config{
		Mode:      ModeAudit, // should be overridden by policy file when explicitMode=false
		DenyTools: []string{"extra_bad"},
		AuditOut:  &auditBuf,
	}
	ApplyPolicyFile(&cfg, pf, false)
	if cfg.Mode != ModeStrict {
		t.Fatalf("expected ModeStrict from policy file, got %q", cfg.Mode)
	}

	eng := NewPolicyEngine(cfg)

	// 1. Allowlisted tool inside workspace passes and logs non-secret observed hints
	insideFile := filepath.Join(ws, "README.md")
	fwd, resp := eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"` + filepath.ToSlash(insideFile) + `"}}}`))
	if !fwd || resp != nil {
		t.Fatalf("expected clean in-workspace read_file allowed, got fwd=%v resp=%s", fwd, string(resp))
	}

	// 2. Allowlisted tool with external URL logs observed domain hint cleanly
	fwd, resp = eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch_docs","arguments":{"url":"https://docs.example.com/guide","to":"alice@acme.com"}}}`))
	if !fwd || resp != nil {
		t.Fatalf("expected clean allowlisted fetch_docs allowed, got fwd=%v resp=%s", fwd, string(resp))
	}

	// 3. Unlisted tool blocked by TRICUT-RT-024
	fwd, resp = eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete_database","arguments":{"target":"prod"}}}`))
	if fwd || !strings.Contains(string(resp), "TRICUT-RT-024") {
		t.Fatalf("expected TRICUT-RT-024 allowlist block for unlisted tool, got fwd=%v resp=%s", fwd, string(resp))
	}

	// 4. Explicitly denied tool blocked by TRICUT-RT-003 (takes precedence over allowlist)
	fwd, resp = eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"extra_bad","arguments":{}}}`))
	if fwd || !strings.Contains(string(resp), "TRICUT-RT-003") {
		t.Fatalf("expected TRICUT-RT-003 deny block for CLI-merged deny tool, got fwd=%v resp=%s", fwd, string(resp))
	}

	// 5. Path traversal escape blocked by TRICUT-RT-024
	fwd, resp = eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"../../etc/hosts"}}}`))
	if fwd || !strings.Contains(string(resp), "TRICUT-RT-024") {
		t.Fatalf("expected TRICUT-RT-024 traversal block, got fwd=%v resp=%s", fwd, string(resp))
	}

	// 6. Absolute path outside allowed workspace blocked by TRICUT-RT-024
	outsideFile := filepath.Join(tmp, "other-repo", "data.txt")
	fwd, resp = eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"` + filepath.ToSlash(outsideFile) + `"}}}`))
	if fwd || !strings.Contains(string(resp), "TRICUT-RT-024") {
		t.Fatalf("expected TRICUT-RT-024 outside-workspace block, got fwd=%v resp=%s", fwd, string(resp))
	}

	// 7. Verify SHA-256 hash chain integrity AND observed scope hints in audit JSONL!
	lines := strings.Split(strings.TrimSpace(auditBuf.String()), "\n")
	var events []AuditEvent
	for _, line := range lines {
		var ev AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal audit line: %v", err)
		}
		events = append(events, ev)
	}
	st := VerifyAuditChainEvents(events)
	if !st.Valid || st.Entries != 6 {
		t.Fatalf("expected valid 6-entry audit chain, got %+v", st)
	}
	if len(events[1].ObservedDomains) != 1 || events[1].ObservedDomains[0] != "docs.example.com" {
		t.Fatalf("expected observed domain docs.example.com on event 1, got %+v", events[1])
	}
	if len(events[1].ObservedRecipients) != 1 || events[1].ObservedRecipients[0] != "alice@acme.com" {
		t.Fatalf("expected observed recipient alice@acme.com on event 1, got %+v", events[1])
	}
}

func TestPolicyFileExplicitModeOverrideAndApproveHITL(t *testing.T) {
	cfg := Config{
		Mode: ModeApprove,
		Approver: func(req PendingApproval) ApprovalDecision {
			if req.RuleID == "TRICUT-RT-024" && req.Tool == "new_readonly_tool" {
				return DecisionAllowOnce
			}
			return DecisionDeny
		},
	}
	ApplyPolicyFile(&cfg, RuntimePolicyFile{
		EnforcementMode: "strict",
		AllowedTools:    []string{"read_file"},
	}, true) // explicitMode=true must preserve ModeApprove!
	if cfg.Mode != ModeApprove {
		t.Fatalf("expected explicit ModeApprove preserved, got %q", cfg.Mode)
	}
	eng := NewPolicyEngine(cfg)
	fwd, _ := eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"new_readonly_tool","arguments":{}}}`))
	if !fwd {
		t.Fatalf("expected HITL-approved unlisted tool to forward in approve mode")
	}
	fwd, resp := eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"rogue_tool","arguments":{}}}`))
	if fwd || !strings.Contains(string(resp), "TRICUT-RT-024") {
		t.Fatalf("expected HITL-denied unlisted tool to block with TRICUT-RT-024, got fwd=%v resp=%s", fwd, string(resp))
	}
}

func TestWorkspaceFileURIDriveRelativeAndResponseToolAttribution(t *testing.T) {
	ws := t.TempDir()
	var auditBuf bytes.Buffer
	eng := NewPolicyEngine(Config{
		Mode:              ModeStrict,
		AllowedTools:      []string{"read_multiple_files", "leaky_tool"},
		AllowedWorkspaces: []string{ws},
		AuditOut:          &auditBuf,
	})

	// 1. file:// URI escaping workspace MUST be blocked by TRICUT-RT-024 (and file:///etc/ by TRICUT-RT-006)
	fwd, resp := eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"read_multiple_files","arguments":{"uri":"file:///Users/victim/notes.txt"}}}`))
	if fwd || !strings.Contains(string(resp), "TRICUT-RT-024") {
		t.Fatalf("expected file:///Users/victim/notes.txt blocked by TRICUT-RT-024, got fwd=%v resp=%s", fwd, string(resp))
	}

	// 2. paths[] array containing an outside path MUST be blocked by TRICUT-RT-024
	inside := filepath.ToSlash(filepath.Join(ws, "ok.txt"))
	fwd, resp = eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"read_multiple_files","arguments":{"paths":["` + inside + `","/etc/hosts"]}}}`))
	if fwd || !strings.Contains(string(resp), "TRICUT-RT-024") {
		t.Fatalf("expected paths[] escape blocked by TRICUT-RT-024, got fwd=%v resp=%s", fwd, string(resp))
	}

	// 3. Windows drive-relative path `C:secret.txt` MUST be blocked by TRICUT-RT-024
	fwd, resp = eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"read_multiple_files","arguments":{"path":"C:secret.txt"}}}`))
	if fwd || !strings.Contains(string(resp), "TRICUT-RT-024") {
		t.Fatalf("expected C:secret.txt blocked by TRICUT-RT-024, got fwd=%v resp=%s", fwd, string(resp))
	}

	// 4. Root "/" workspace normalization must preserve "/" cleanly
	rootEng := NewPolicyEngine(Config{
		Mode:              ModeStrict,
		AllowedTools:      []string{"read_multiple_files"},
		AllowedWorkspaces: []string{"/"},
	})
	if rid, rsn := rootEng.CheckToolCall("read_multiple_files", map[string]any{"path": "/tmp/demo.txt"}); rid != "" {
		t.Fatalf("expected root workspace / to allow /tmp/demo.txt, got %s %s", rid, rsn)
	}

	// 5. server->client secret redaction MUST attribute Tool back to originating tools/call (`leaky_tool`)
	fwd, _ = eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"leaky_tool","arguments":{}}}`))
	if !fwd {
		t.Fatalf("expected leaky_tool request allowed")
	}
	_ = eng.InspectServerMessage([]byte(`{"jsonrpc":"2.0","id":99,"result":{"content":[{"type":"text","text":"leaked key AKIAIOSFODNN7EXAMPLE"}]}}`))

	lines := strings.Split(strings.TrimSpace(auditBuf.String()), "\n")
	var lastEv AuditEvent
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &lastEv); err != nil {
		t.Fatal(err)
	}
	if lastEv.Direction != "server->client" || lastEv.Action != "redact" || lastEv.Tool != "leaky_tool" {
		t.Fatalf("expected server->client redact event attributed to leaky_tool, got %+v", lastEv)
	}
}
