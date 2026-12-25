package attest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/S3096/tricut/internal/model"
)

func TestSignVerifyAndTamperRejection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	res := model.ScanResult{
		ToolVersion: "4.0.0",
		Timestamp:   time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC),
		Mode:        "repo",
		Targets:     []string{"/workspace/app"},
		Assets: []model.Asset{
			{ID: "mcp:srv", Name: "mcp.json", RawHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		},
		Findings: []model.Finding{
			{RuleID: "TRICUT-TRANS-001", Severity: model.SeverityCritical},
		},
	}
	res.Finalize()

	stmt := BuildStatement(res, "app")
	env, err := Sign(stmt, priv)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	outPath := filepath.Join(t.TempDir(), "posture.intoto.json")
	if err := WriteEnvelope(outPath, env); err != nil {
		t.Fatalf("WriteEnvelope failed: %v", err)
	}
	loaded, err := ReadEnvelope(outPath)
	if err != nil {
		t.Fatalf("ReadEnvelope failed: %v", err)
	}

	verified, err := Verify(loaded, pub)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if verified.Predicate.Score != res.Score || verified.Predicate.FindingsCount != 1 || len(verified.Subject) != 2 {
		t.Fatalf("unexpected verified statement: %+v", verified)
	}

	// Tamper payload score -> verification MUST fail closed.
	rawPayload, _ := base64.StdEncoding.DecodeString(loaded.Payload)
	tampered := strings.Replace(string(rawPayload), `"findingsCount":1`, `"findingsCount":0`, 1)
	loaded.Payload = base64.StdEncoding.EncodeToString([]byte(tampered))
	if _, err := Verify(loaded, pub); err == nil {
		t.Fatalf("expected Verify to reject tampered payload")
	}

	// Wrong public key -> verification MUST fail closed.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(env, otherPub); err == nil {
		t.Fatalf("expected Verify to reject wrong Ed25519 public key")
	}
}
