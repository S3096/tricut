package attest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/model"
)

const (
	// StatementType is the standard in-toto v1 attestation statement schema URI.
	StatementType = "https://in-toto.io/Statement/v1"
	// PredicateType identifies Tricut's AI Agent Security Posture SLSA predicate.
	PredicateType = "https://tricut.dev/attestation/posture/v1"
	// DSSEPayloadType is the standard MIME type for DSSE-wrapped in-toto statements.
	DSSEPayloadType = "application/vnd.in-toto+json"
)

// Subject binds a scanned target or AI asset to its cryptographic SHA-256 digest.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// PosturePredicate records tamper-evident AI security audit posture metrics for CI/CD supply-chain gates.
type PosturePredicate struct {
	Tool           string    `json:"tool"`
	ToolVersion    string    `json:"toolVersion"`
	ScannedAt      time.Time `json:"scannedAt"`
	Mode           string    `json:"mode"`
	Targets        []string  `json:"targets"`
	Score          int       `json:"score"`
	Grade          string    `json:"grade"`
	AssetsCount    int       `json:"assetsCount"`
	FindingsCount  int       `json:"findingsCount"`
	CriticalCount  int       `json:"criticalCount"`
	HighCount      int       `json:"highCount"`
	TrifectaChains int       `json:"trifectaChains"`
	MinCutActions  int       `json:"minCutActions"`
	FindingRuleIDs []string  `json:"findingRuleIds,omitempty"`
}

// Statement follows the official in-toto Statement v1 specification.
type Statement struct {
	Type          string           `json:"_type"`
	Subject       []Subject        `json:"subject"`
	PredicateType string           `json:"predicateType"`
	Predicate     PosturePredicate `json:"predicate"`
}

// DSSESignature stores one Ed25519 signature inside a DSSE envelope.
type DSSESignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// DSSEEnvelope is the standard Dead Simple Signing Envelope for in-toto attestations.
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DSSESignature `json:"signatures"`
}

// BuildStatement creates a deterministic in-toto v1 Statement from a Tricut ScanResult.
func BuildStatement(res model.ScanResult, subjectName string) Statement {
	ts := res.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	if strings.TrimSpace(subjectName) == "" {
		if len(res.Targets) > 0 {
			subjectName = res.Targets[0]
		} else {
			subjectName = "workspace"
		}
	}

	// Build deterministic subject list: aggregate workspace digest + per-asset SHA-256 digests.
	h := sha256.New()
	assetSubs := make([]Subject, 0, len(res.Assets))
	for _, a := range res.Assets {
		if a.RawHash == "" {
			continue
		}
		assetSubs = append(assetSubs, Subject{
			Name:   a.Name,
			Digest: map[string]string{"sha256": a.RawHash},
		})
	}
	sort.Slice(assetSubs, func(i, j int) bool { return assetSubs[i].Name < assetSubs[j].Name })
	for _, s := range assetSubs {
		_, _ = fmt.Fprintf(h, "%s:%s\n", s.Name, s.Digest["sha256"])
	}
	aggDigest := hex.EncodeToString(h.Sum(nil))

	subjects := make([]Subject, 0, 1+len(assetSubs))
	subjects = append(subjects, Subject{
		Name:   subjectName,
		Digest: map[string]string{"sha256": aggDigest},
	})
	subjects = append(subjects, assetSubs...)

	ruleSet := map[string]bool{}
	crit, high := 0, 0
	for _, f := range res.Findings {
		ruleSet[f.RuleID] = true
		switch f.Severity {
		case model.SeverityCritical:
			crit++
		case model.SeverityHigh:
			high++
		}
	}
	ruleIDs := make([]string, 0, len(ruleSet))
	for id := range ruleSet {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)

	return Statement{
		Type:          StatementType,
		Subject:       subjects,
		PredicateType: PredicateType,
		Predicate: PosturePredicate{
			Tool:           "tricut",
			ToolVersion:    res.ToolVersion,
			ScannedAt:      ts.UTC(),
			Mode:           res.Mode,
			Targets:        append([]string(nil), res.Targets...),
			Score:          res.Score,
			Grade:          res.Grade,
			AssetsCount:    len(res.Assets),
			FindingsCount:  len(res.Findings),
			CriticalCount:  crit,
			HighCount:      high,
			TrifectaChains: len(res.TrifectaPaths),
			MinCutActions:  len(res.MinCutPlan.Actions),
			FindingRuleIDs: ruleIDs,
		},
	}
}

// dssePAE computes the standard DSSE Pre-Authentication Encoding:
// "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body
func dssePAE(payloadType string, payload []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(prefix)+len(payload))
	out = append(out, prefix...)
	out = append(out, payload...)
	return out
}

// KeyID returns the deterministic 16-hex-char SHA-256 fingerprint of an Ed25519 public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

// Sign wraps stmt in a standards-compliant DSSE envelope signed with Ed25519.
func Sign(stmt Statement, priv ed25519.PrivateKey) (DSSEEnvelope, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return DSSEEnvelope{}, fmt.Errorf("invalid Ed25519 private key length %d", len(priv))
	}
	payloadBytes, err := json.Marshal(stmt)
	if err != nil {
		return DSSEEnvelope{}, fmt.Errorf("marshal in-toto statement: %w", err)
	}
	pae := dssePAE(DSSEPayloadType, payloadBytes)
	sig := ed25519.Sign(priv, pae)
	pub := priv.Public().(ed25519.PublicKey)
	return DSSEEnvelope{
		PayloadType: DSSEPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payloadBytes),
		Signatures: []DSSESignature{
			{
				KeyID: KeyID(pub),
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}, nil
}

// Verify cryptographically verifies a DSSE-signed in-toto posture attestation against pub
// and returns the verified Statement. Any payload tampering, signature mismatch, or key mismatch fails closed.
func Verify(env DSSEEnvelope, pub ed25519.PublicKey) (Statement, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Statement{}, fmt.Errorf("invalid Ed25519 public key length %d", len(pub))
	}
	if env.PayloadType != DSSEPayloadType {
		return Statement{}, fmt.Errorf("unexpected DSSE payloadType %q (want %q)", env.PayloadType, DSSEPayloadType)
	}
	if len(env.Signatures) == 0 || len(env.Signatures) > 16 {
		return Statement{}, fmt.Errorf("DSSE envelope has invalid signature count %d (expected 1..16)", len(env.Signatures))
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return Statement{}, fmt.Errorf("decode DSSE base64 payload: %w", err)
	}
	pae := dssePAE(env.PayloadType, payloadBytes)

	valid := false
	for _, s := range env.Signatures {
		sigBytes, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, pae, sigBytes) {
			valid = true
			break
		}
	}
	if !valid {
		return Statement{}, fmt.Errorf("Ed25519 DSSE signature verification failed (tampered payload or wrong public key)")
	}

	var stmt Statement
	if err := json.Unmarshal(payloadBytes, &stmt); err != nil {
		return Statement{}, fmt.Errorf("unmarshal verified in-toto statement: %w", err)
	}
	if stmt.Type != StatementType || stmt.PredicateType != PredicateType {
		return Statement{}, fmt.Errorf("unexpected statement/predicate type: %s / %s", stmt.Type, stmt.PredicateType)
	}
	if len(stmt.Subject) == 0 {
		return Statement{}, fmt.Errorf("in-toto statement contains zero subjects")
	}
	return stmt, nil
}

// WriteEnvelope writes a DSSE envelope as formatted JSON to path.
func WriteEnvelope(path string, env DSSEEnvelope) error {
	b, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// ReadEnvelope loads a DSSE envelope JSON file from disk.
func ReadEnvelope(path string) (DSSEEnvelope, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return DSSEEnvelope{}, err
	}
	var env DSSEEnvelope
	if err := json.Unmarshal(b, &env); err != nil {
		return DSSEEnvelope{}, err
	}
	return env, nil
}
