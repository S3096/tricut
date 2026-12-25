package ruleengine

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// PackManifest pins every YAML rule file in a community rule pack with SHA-256 hashes
// and an optional Ed25519 cryptographic signature (`pack.sig.json`).
type PackManifest struct {
	PackName  string            `json:"pack_name"`
	SignedAt  time.Time         `json:"signed_at"`
	Files     map[string]string `json:"files"` // relative slash path -> SHA-256 hex
	Signature string            `json:"signature"`
}

func canonicalPackBytes(m PackManifest) []byte {
	keys := make([]string, 0, len(m.Files))
	for k := range m.Files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("tricut-rule-pack-v1\n")
	b.WriteString(m.PackName + "\n")
	for _, k := range keys {
		b.WriteString(k + ":" + m.Files[k] + "\n")
	}
	return []byte(b.String())
}

// SignPack hashes all YAML rules inside packDir, validates them, signs the canonical manifest
// with the Ed25519 private key (base64 PEM/raw), and writes pack.sig.json into packDir.
func SignPack(packDir string, privKey ed25519.PrivateKey) (PackManifest, error) {
	issues, checked, err := ValidatePath(packDir)
	if err != nil {
		return PackManifest{}, err
	}
	if checked == 0 {
		return PackManifest{}, fmt.Errorf("no YAML rules found in %s", packDir)
	}
	for _, iss := range issues {
		if iss.Level == "error" {
			return PackManifest{}, fmt.Errorf("rule validation error in %s: %s", iss.File, iss.Message)
		}
	}

	files, err := hashPackYAML(packDir)
	if err != nil {
		return PackManifest{}, err
	}
	m := PackManifest{
		PackName: filepath.Base(filepath.Clean(packDir)),
		SignedAt: time.Now().UTC(),
		Files:    files,
	}
	sig := ed25519.Sign(privKey, canonicalPackBytes(m))
	m.Signature = base64.StdEncoding.EncodeToString(sig)

	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return PackManifest{}, err
	}
	if err := os.WriteFile(filepath.Join(packDir, "pack.sig.json"), out, 0o644); err != nil {
		return PackManifest{}, err
	}
	return m, nil
}

// VerifyAndInstallPack cryptographically verifies a signed community rule pack against pubKey
// (when pubKey != nil), strictly validates every rule YAML, prevents path traversal, and installs
// the verified rules into destDir.
func VerifyAndInstallPack(srcDir, destDir string, pubKey ed25519.PublicKey) (int, error) {
	sigPath := filepath.Join(srcDir, "pack.sig.json")
	if len(pubKey) > 0 {
		b, err := os.ReadFile(sigPath)
		if err != nil {
			return 0, fmt.Errorf("missing pack signature %s: %w", sigPath, err)
		}
		var m PackManifest
		if err := json.Unmarshal(b, &m); err != nil {
			return 0, fmt.Errorf("parse pack.sig.json: %w", err)
		}
		sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(m.Signature))
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			return 0, fmt.Errorf("invalid Ed25519 signature encoding in pack.sig.json")
		}
		if !ed25519.Verify(pubKey, canonicalPackBytes(m), sigBytes) {
			return 0, fmt.Errorf("Ed25519 signature verification FAILED for rule pack %q", m.PackName)
		}
		actual, err := hashPackYAML(srcDir)
		if err != nil {
			return 0, err
		}
		if len(actual) != len(m.Files) {
			return 0, fmt.Errorf("rule pack file count mismatch: manifest=%d actual=%d", len(m.Files), len(actual))
		}
		for rel, wantHash := range m.Files {
			if actual[rel] != wantHash {
				return 0, fmt.Errorf("tampered rule file detected in pack: %s", rel)
			}
		}
	}

	issues, checked, err := ValidatePath(srcDir)
	if err != nil {
		return 0, err
	}
	if checked == 0 {
		return 0, fmt.Errorf("no valid YAML rule files in %s", srcDir)
	}
	for _, iss := range issues {
		if iss.Level == "error" {
			return 0, fmt.Errorf("refusing to install invalid rule %s: %s", iss.File, iss.Message)
		}
	}

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return 0, err
	}
	files, err := hashPackYAML(srcDir)
	if err != nil {
		return 0, err
	}
	installed := 0
	for rel := range files {
		cleanRel := filepath.Clean(filepath.FromSlash(rel))
		if strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
			return installed, fmt.Errorf("unsafe path in rule pack: %s", rel)
		}
		srcFile := filepath.Join(srcDir, cleanRel)
		dstFile := filepath.Join(destDir, cleanRel)
		if err := os.MkdirAll(filepath.Dir(dstFile), 0o755); err != nil {
			return installed, err
		}
		data, err := os.ReadFile(srcFile)
		if err != nil {
			return installed, err
		}
		if err := os.WriteFile(dstFile, data, 0o644); err != nil {
			return installed, err
		}
		installed++
	}
	return installed, nil
}

func hashPackYAML(dir string) (map[string]string, error) {
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		low := strings.ToLower(d.Name())
		if !strings.HasSuffix(low, ".yaml") && !strings.HasSuffix(low, ".yml") {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		files[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		return nil
	})
	return files, err
}
