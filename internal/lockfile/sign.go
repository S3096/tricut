package lockfile

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/model"
)

// SignatureEnvelope binds a Tricut lockfile with an Ed25519 cryptographic attestation
// preventing silent lockfile regeneration by a repo-write attacker.
type SignatureEnvelope struct {
	Algorithm string    `json:"algorithm"` // "ed25519"
	KeyID     string    `json:"key_id"`    // first 16 hex chars of SHA-256(public_key)
	PublicKey string    `json:"public_key"`
	Sig       string    `json:"sig"`
	SignedAt  time.Time `json:"signed_at"`
}

// GenerateKeyPair generates an Ed25519 key pair and saves PKCS#8 private key (`0600`)
// and PKIX public key (`0644`) into dir.
func GenerateKeyPair(dir string) (privPath, pubPath string, priv ed25519.PrivateKey, pub ed25519.PublicKey, err error) {
	pub, priv, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", nil, nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", nil, nil, err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", nil, nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", nil, nil, err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	privPath = filepath.Join(dir, "tricut-lock.key")
	pubPath = filepath.Join(dir, "tricut-lock.pub")
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		return "", "", nil, nil, err
	}
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
		return "", "", nil, nil, err
	}
	return privPath, pubPath, priv, pub, nil
}

// LoadPrivateKey loads a PEM-encoded PKCS#8 Ed25519 private key from disk.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("invalid PEM private key in %s", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key %s: %w", path, err)
	}
	edPriv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key in %s is not Ed25519", path)
	}
	return edPriv, nil
}

// LoadPublicKey loads a PEM-encoded PKIX Ed25519 public key from disk.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("invalid PEM public key in %s", path)
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key %s: %w", path, err)
	}
	edPub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key in %s is not Ed25519", path)
	}
	return edPub, nil
}

func canonicalLockPayload(lf Lockfile) ([]byte, error) {
	entries := lf.Entries
	if entries == nil {
		entries = []Entry{}
	}
	unsigned := struct {
		Version     string    `json:"version"`
		GeneratedAt time.Time `json:"generated_at"`
		Entries     []Entry   `json:"entries"`
	}{
		Version:     lf.Version,
		GeneratedAt: lf.GeneratedAt.UTC(),
		Entries:     entries,
	}
	return json.Marshal(unsigned)
}

// Sign cryptographically signs lf in-place using an Ed25519 private key.
func Sign(lf *Lockfile, priv ed25519.PrivateKey) error {
	if lf == nil {
		return fmt.Errorf("nil lockfile")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid Ed25519 private key length")
	}
	payload, err := canonicalLockPayload(*lf)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, payload)
	sum := sha256.Sum256(pub)
	lf.Signature = &SignatureEnvelope{
		Algorithm: "ed25519",
		KeyID:     hex.EncodeToString(sum[:8]),
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Sig:       base64.StdEncoding.EncodeToString(sig),
		SignedAt:  time.Now().UTC(),
	}
	return nil
}

// VerifySignature validates the lockfile's Ed25519 signature against the trusted public key.
func VerifySignature(lf Lockfile, trustedPub ed25519.PublicKey) error {
	if lf.Signature == nil {
		return fmt.Errorf("lockfile is unsigned (expected Ed25519 signature)")
	}
	if !strings.EqualFold(lf.Signature.Algorithm, "ed25519") {
		return fmt.Errorf("unsupported signature algorithm %q", lf.Signature.Algorithm)
	}
	if len(trustedPub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid Ed25519 public key")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(lf.Signature.Sig)
	if err != nil {
		return fmt.Errorf("invalid base64 signature: %w", err)
	}
	payload, err := canonicalLockPayload(lf)
	if err != nil {
		return err
	}
	if !ed25519.Verify(trustedPub, payload, sigBytes) {
		return fmt.Errorf("Ed25519 signature verification failed (lockfile tampered or wrong public key)")
	}
	return nil
}

// VerifyWithPublicKey reads lockPath once (preventing TOCTOU races) and verifies both
// the Ed25519 signature and asset drift against the exact same lockfile snapshot.
func VerifyWithPublicKey(lockPath string, currentAssets []model.Asset, pub ed25519.PublicKey) (DriftReport, error) {
	lf, err := Read(lockPath)
	if err != nil {
		return DriftReport{}, err
	}
	rep := verifyLoaded(lockPath, lf, currentAssets)
	if len(pub) > 0 {
		rep.SignatureChecked = true
		if err := VerifySignature(lf, pub); err != nil {
			rep.SignatureVerified = false
			rep.SignatureError = err.Error()
			rep.Clean = false
		} else {
			rep.SignatureVerified = true
		}
	}
	return rep, nil
}
