package proxy

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestEntropyAndHexSecretDetectionEdgeCases(t *testing.T) {
	if h := ShannonEntropy(""); h != 0 {
		t.Fatalf("expected 0 entropy for empty string, got %f", h)
	}
	if h := ShannonEntropy("aaaaaaaaaa"); h != 0 {
		t.Fatalf("expected 0 entropy for constant string, got %f", h)
	}
	// High-entropy opaque 84-char secret token (>=5.35 bits/char)
	highEnt := "aB9kL2mN5pQ8rS1tU4vW7xY0zC3dE6fG9hI2jK5lM8nO1pP4qR7sT0uV3wX6yZ9A2B5C8D1E4F7G0H3I6J9K"
	if ShannonEntropy(highEnt) < 5.35 {
		t.Fatalf("expected high entropy >=5.35, got %f", ShannonEntropy(highEnt))
	}
	if _, hit := DetectHighEntropySecretBlob(`{"blob":"` + highEnt + `"}`); !hit {
		t.Fatalf("expected high-entropy opaque blob to be caught")
	}
	// URL-safe base64 encoded secret
	urlSafe := base64.RawURLEncoding.EncodeToString([]byte("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"))
	if _, hit := DetectHighEntropySecretBlob(`{"u":"` + urlSafe + `"}`); !hit {
		t.Fatalf("expected URL-safe base64 secret to be caught")
	}
	// Hex-encoded private key
	hexKey := hex.EncodeToString([]byte("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIA=="))
	if _, hit := DetectHighEntropySecretBlob(`{"h":"` + hexKey + `"}`); !hit {
		t.Fatalf("expected hex-encoded private key to be caught")
	}
}
