package proxy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignedActionReceipts_EmitVerifyAndDetectTamper(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var receiptBuf bytes.Buffer
	eng := NewPolicyEngine(Config{
		Mode:       ModeStrict,
		ReceiptKey: priv,
		ReceiptOut: &receiptBuf,
	})

	// 1 allowed call + 1 blocked call -> 2 signed receipts.
	_, _ = eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"README.md"}}}`))
	_, _ = eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"~/.ssh/id_rsa"}}}`))

	rcptFile := filepath.Join(t.TempDir(), "receipts.jsonl")
	if err := os.WriteFile(rcptFile, receiptBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := VerifyReceiptsFile(rcptFile, pub)
	if err != nil || n != 2 {
		t.Fatalf("expected 2 verified receipts, n=%d err=%v", n, err)
	}

	// Tamper "block" -> "allow" in the receipts log: Ed25519 MUST reject!
	tampered := strings.Replace(receiptBuf.String(), `"action":"block"`, `"action":"allow"`, 1)
	tamperedFile := filepath.Join(t.TempDir(), "tampered.jsonl")
	_ = os.WriteFile(tamperedFile, []byte(tampered), 0o600)
	if _, err := VerifyReceiptsFile(tamperedFile, pub); err == nil {
		t.Fatalf("expected VerifyReceiptsFile to reject tampered action receipt")
	}

	// Wrong public key MUST also fail!
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := VerifyReceiptsFile(rcptFile, otherPub); err == nil {
		t.Fatalf("expected VerifyReceiptsFile to reject wrong public key")
	}
	if err := VerifyReceipt(ActionReceipt{}, ed25519.PublicKey("short")); err == nil {
		t.Fatalf("expected invalid key length error")
	}
	if err := VerifyReceipt(ActionReceipt{ReceiptID: "r1", Signature: "not-valid-b64"}, pub); err == nil {
		t.Fatalf("expected malformed signature error")
	}
	badFile := filepath.Join(t.TempDir(), "bad.jsonl")
	_ = os.WriteFile(badFile, []byte("\n{broken\n"), 0o600)
	if _, err := VerifyReceiptsFile(badFile, pub); err == nil {
		t.Fatalf("expected malformed JSONL receipt error")
	}
	if _, err := VerifyReceiptsFile(filepath.Join(t.TempDir(), "missing.jsonl"), pub); err == nil {
		t.Fatalf("expected missing file error")
	}
}

func TestSecretBrokerAndIntentEdgeCases(t *testing.T) {
	b := NewSecretBroker()
	if err := b.AddRule(SecretRule{Name: "", Value: "v", AllowedHosts: []string{"a.com"}}); err == nil {
		t.Fatalf("expected empty name error")
	}
	if err := b.AddRule(SecretRule{Name: "K", Value: "", AllowedHosts: []string{"a.com"}}); err == nil {
		t.Fatalf("expected empty value error")
	}
	if err := b.AddRule(SecretRule{Name: "K", Value: "v", AllowedHosts: nil}); err == nil {
		t.Fatalf("expected empty hosts error")
	}
	t.Setenv("TRICUT_TEST_BROKER_SECRET", "super-secret-value-123456")
	rule, err := ParseBrokerSpec("MY_KEY=TRICUT_TEST_BROKER_SECRET@api.example.com,*.trusted.example")
	if err != nil || rule.Value != "super-secret-value-123456" || len(rule.AllowedHosts) != 2 {
		t.Fatalf("ParseBrokerSpec valid failed: %+v %v", rule, err)
	}
	_ = b.AddRule(rule)
	if _, err := ParseBrokerSpec("missing-at-symbol"); err == nil {
		t.Fatalf("expected invalid spec error")
	}
	if _, err := ParseBrokerSpec("MISSING_ENV_XYZ@api.example.com"); err == nil {
		t.Fatalf("expected unset env error")
	}
	if !hostAllowed("sub.trusted.example", rule.AllowedHosts) || hostAllowed("evil.example", rule.AllowedHosts) {
		t.Fatalf("wildcard hostAllowed mismatch")
	}
	if rid, _ := b.ValidateToolCallHandles(`{"a":"tricut://secret/UNKNOWN"}`); rid != "TRICUT-RT-020" {
		t.Fatalf("expected unknown handle blocked, got %q", rid)
	}
	if _, _, rid, _ := b.InjectHTTPRequest("://bad-url", nil, nil); rid != "TRICUT-RT-020" {
		t.Fatalf("expected bad URL rejected, got %q", rid)
	}

	// Workspace-edit intent allows local edit but blocks external comms + long intent truncation.
	longIntent := "Refactor local Go packages cleanly and format workspace imports " + strings.Repeat("x", 60)
	if ClassifyIntent(longIntent) != IntentWorkspaceEdit {
		t.Fatalf("expected IntentWorkspaceEdit")
	}
	if rid, _ := EvaluateIntentAlignment(longIntent, "write_file", `{}`); rid != "" {
		t.Fatalf("expected local write_file allowed under workspace-edit intent, got %q", rid)
	}
	if rid, rsn := EvaluateIntentAlignment(longIntent, "send_slack", `{}`); rid != "TRICUT-RT-021" || !strings.Contains(rsn, "...") {
		t.Fatalf("expected send_slack blocked & truncated intent, got rid=%q rsn=%q", rid, rsn)
	}
}
