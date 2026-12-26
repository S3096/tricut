package ruleengine

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/netutil"
)

// UpdateSummary reports the outcome of a signed rule pack update (`tricut rules update`).
type UpdateSummary struct {
	Source         string `json:"source"`
	PackName       string `json:"pack_name"`
	InstalledCount int    `json:"installed_count"`
	DestDir        string `json:"dest_dir"`
	VerifiedSig    bool   `json:"verified_signature"`
}

// VerifyManifestSignature parses a signed pack.sig.json payload and cryptographically verifies its
// Ed25519 signature against pubKey purely in memory (zero network or disk I/O).
func VerifyManifestSignature(manifestBytes []byte, pubKey ed25519.PublicKey) (PackManifest, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return PackManifest{}, fmt.Errorf("remote rule catalog updates require an Ed25519 --pubkey for cryptographic verification")
	}
	var m PackManifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return PackManifest{}, fmt.Errorf("parse remote pack.sig.json: %w", err)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(m.Signature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return PackManifest{}, fmt.Errorf("invalid Ed25519 signature encoding in remote pack.sig.json")
	}
	if !ed25519.Verify(pubKey, canonicalPackBytes(m), sigBytes) {
		return PackManifest{}, fmt.Errorf("Ed25519 signature verification FAILED for remote rule pack %q", m.PackName)
	}
	if len(m.Files) == 0 {
		return PackManifest{}, fmt.Errorf("remote rule pack %q lists zero rule files", m.PackName)
	}
	return m, nil
}

// UpdateFromSource syncs a signed community rule pack from either a local directory/mirror
// or an HTTP/HTTPS catalog URL (serving `pack.sig.json` + listed `.yaml` rule files),
// cryptographically verifying the Ed25519 signature & per-file SHA-256 digests BEFORE installing.
func UpdateFromSource(ctx context.Context, source, destDir string, pubKey ed25519.PublicKey) (UpdateSummary, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		return UpdateSummary{}, fmt.Errorf("rule update source URL or directory is required")
	}
	if strings.TrimSpace(destDir) == "" {
		destDir = filepath.Join(".tricut", "rules", "community")
	}

	lower := strings.ToLower(source)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		n, err := VerifyAndInstallPack(source, destDir, pubKey)
		if err != nil {
			return UpdateSummary{}, err
		}
		return UpdateSummary{
			Source:         source,
			PackName:       filepath.Base(filepath.Clean(source)),
			InstalledCount: n,
			DestDir:        destDir,
			VerifiedSig:    len(pubKey) > 0,
		}, nil
	}

	if len(pubKey) != ed25519.PublicKeySize {
		return UpdateSummary{}, fmt.Errorf("remote rule catalog updates require an Ed25519 --pubkey for cryptographic verification")
	}

	baseURL := strings.TrimRight(source, "/")
	manifestURL := baseURL + "/pack.sig.json"
	if strings.HasSuffix(baseURL, "/pack.sig.json") {
		manifestURL = baseURL
		baseURL = strings.TrimSuffix(baseURL, "/pack.sig.json")
	}

	client := netutil.NewHTTPClient(15 * time.Second)
	manifestBytes, err := httpFetchBounded(ctx, client, manifestURL, 1*1024*1024)
	if err != nil {
		return UpdateSummary{}, fmt.Errorf("fetch pack.sig.json from %s: %w", manifestURL, err)
	}
	m, err := VerifyManifestSignature(manifestBytes, pubKey)
	if err != nil {
		return UpdateSummary{}, err
	}

	// Stage downloads into an isolated temp directory, verify every SHA-256 + strict YAML lint, then atomically install.
	stageDir, err := os.MkdirTemp("", "tricut-rules-update-*")
	if err != nil {
		return UpdateSummary{}, err
	}
	defer os.RemoveAll(stageDir)

	if err := os.WriteFile(filepath.Join(stageDir, "pack.sig.json"), manifestBytes, 0o600); err != nil {
		return UpdateSummary{}, err
	}
	for rel, wantHash := range m.Files {
		cleanRel := filepath.ToSlash(filepath.Clean(rel))
		if strings.HasPrefix(cleanRel, "..") || strings.HasPrefix(cleanRel, "/") ||
			(!strings.HasSuffix(strings.ToLower(cleanRel), ".yaml") && !strings.HasSuffix(strings.ToLower(cleanRel), ".yml")) {
			return UpdateSummary{}, fmt.Errorf("unsafe non-YAML entry in remote pack manifest: %q", rel)
		}
		fileURL := baseURL + "/" + cleanRel
		body, ferr := httpFetchBounded(ctx, client, fileURL, 512*1024)
		if ferr != nil {
			return UpdateSummary{}, fmt.Errorf("fetch rule %s: %w", cleanRel, ferr)
		}
		sum := sha256.Sum256(body)
		gotHash := hex.EncodeToString(sum[:])
		if gotHash != wantHash {
			return UpdateSummary{}, fmt.Errorf("SHA-256 mismatch on remote rule %s (tampered download)", cleanRel)
		}
		dst := filepath.Join(stageDir, filepath.FromSlash(cleanRel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return UpdateSummary{}, err
		}
		if err := os.WriteFile(dst, body, 0o644); err != nil {
			return UpdateSummary{}, err
		}
	}

	n, err := VerifyAndInstallPack(stageDir, destDir, pubKey)
	if err != nil {
		return UpdateSummary{}, err
	}
	return UpdateSummary{
		Source:         source,
		PackName:       m.PackName,
		InstalledCount: n,
		DestDir:        destDir,
		VerifiedSig:    true,
	}, nil
}

func httpFetchBounded(ctx context.Context, client *http.Client, targetURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "tricut-rules-updater")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}
