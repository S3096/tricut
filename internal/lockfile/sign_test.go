package lockfile

import (
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestEd25519SignAndTamperDetection(t *testing.T) {
	tmp := t.TempDir()
	keyDir := filepath.Join(tmp, "keys")
	privPath, pubPath, _, _, err := GenerateKeyPair(keyDir)
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	priv, err := LoadPrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateKey failed: %v", err)
	}
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKey failed: %v", err)
	}

	assets := []model.Asset{
		{ID: "mcp:fs", Kind: model.AssetMCPServer, Adapter: "claudecode", Name: "fs", Path: ".mcp.json", RawHash: "abc123"},
	}
	lf := Build(assets)
	if err := Sign(&lf, priv); err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	lockPath := filepath.Join(tmp, "tricut.lock.json")
	if err := Write(lockPath, lf); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	// Clean verify with trusted public key passes!
	rep, err := VerifyWithPublicKey(lockPath, assets, pub)
	if err != nil || !rep.Clean || !rep.SignatureChecked || !rep.SignatureVerified {
		t.Fatalf("expected clean signed verification, got err=%v rep=%+v", err, rep)
	}

	// Tamper with an entry hash inside tricut.lock.json (simulating attacker rewriting lockfile)
	tampered, err := Read(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered.Entries[0].SHA256 = "evil999"
	if err := Write(lockPath, tampered); err != nil {
		t.Fatal(err)
	}
	assetsTampered := []model.Asset{
		{ID: "mcp:fs", Kind: model.AssetMCPServer, Adapter: "claudecode", Name: "fs", Path: ".mcp.json", RawHash: "evil999"},
	}
	// Unsigned verify would think hashes match, but VerifyWithPublicKey MUST reject tampered signature!
	rep2, err := VerifyWithPublicKey(lockPath, assetsTampered, pub)
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Clean || rep2.SignatureVerified || rep2.SignatureError == "" {
		t.Fatalf("expected Ed25519 tamper rejection, got %+v", rep2)
	}
}
