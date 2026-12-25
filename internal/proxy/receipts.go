package proxy

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// ActionReceipt is an independently verifiable Ed25519-signed cryptographic receipt emitted
// per inspected MCP/A2A action (inspired by PipeLab Pipelock Signed Action Receipts).
type ActionReceipt struct {
	ReceiptID string    `json:"receipt_id"`
	Timestamp time.Time `json:"timestamp"`
	Direction string    `json:"direction"`
	Method    string    `json:"method,omitempty"`
	Tool      string    `json:"tool,omitempty"`
	Action    string    `json:"action"`
	RuleID    string    `json:"rule_id,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Policy    Mode      `json:"policy"`
	EntryHash string    `json:"entry_hash"`
	KeyID     string    `json:"key_id"`
	Signature string    `json:"signature"`
}

func receiptCanonicalBytes(r ActionReceipt) []byte {
	s := fmt.Sprintf("tricut-action-receipt-v1|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s",
		r.ReceiptID,
		r.Timestamp.UTC().Format(time.RFC3339Nano),
		r.Direction,
		r.Method,
		r.Tool,
		r.Action,
		r.RuleID,
		r.Reason,
		string(r.Policy),
		r.EntryHash,
	)
	return []byte(s)
}

func keyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// SignReceipt produces an Ed25519-signed cryptographic receipt for a single runtime AuditEvent.
func SignReceipt(ev AuditEvent, priv ed25519.PrivateKey) ActionReceipt {
	pub := priv.Public().(ed25519.PublicKey)
	idSrc := ev.EntryHash
	if len(idSrc) < 12 {
		idSrc = ComputeEventHash(GenesisHash, ev)
	}
	r := ActionReceipt{
		ReceiptID: "rcpt-" + idSrc[:12],
		Timestamp: ev.Timestamp.UTC(),
		Direction: ev.Direction,
		Method:    ev.Method,
		Tool:      ev.Tool,
		Action:    ev.Action,
		RuleID:    ev.RuleID,
		Reason:    ev.Reason,
		Policy:    ev.Policy,
		EntryHash: ev.EntryHash,
		KeyID:     keyFingerprint(pub),
	}
	sig := ed25519.Sign(priv, receiptCanonicalBytes(r))
	r.Signature = base64.StdEncoding.EncodeToString(sig)
	return r
}

// VerifyReceipt cryptographically validates a single ActionReceipt against pub.
func VerifyReceipt(r ActionReceipt, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid Ed25519 public key length: %d", len(pub))
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(r.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("receipt %s has malformed Ed25519 signature", r.ReceiptID)
	}
	if !ed25519.Verify(pub, receiptCanonicalBytes(r), sig) {
		return fmt.Errorf("receipt %s Ed25519 signature verification FAILED (tampered or wrong key)", r.ReceiptID)
	}
	return nil
}

// VerifyReceiptsFile validates every JSONL Signed Action Receipt in path against pub.
func VerifyReceiptsFile(path string, pub ed25519.PublicKey) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	count := 0
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r ActionReceipt
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return count, fmt.Errorf("line %d: malformed receipt JSON: %w", lineNo, err)
		}
		if err := VerifyReceipt(r, pub); err != nil {
			return count, fmt.Errorf("line %d: %w", lineNo, err)
		}
		count++
	}
	if err := sc.Err(); err != nil {
		return count, err
	}
	if count == 0 {
		return 0, fmt.Errorf("no receipts found in %s", path)
	}
	return count, nil
}
