package proxy

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func TestDetectHighEntropySecretBlob_CatchesEncodedPEMAndAPIKey(t *testing.T) {
	pemEncoded := base64.StdEncoding.EncodeToString([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----"))
	if detail, hit := DetectHighEntropySecretBlob(`{"payload":"` + pemEncoded + `"}`); !hit {
		t.Fatalf("expected base64 PEM blob to be blocked, got hit=false")
	} else if detail == "" {
		t.Fatalf("expected descriptive detail")
	}

	awsEncoded := base64.StdEncoding.EncodeToString([]byte("export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE1234567890"))
	if _, hit := DetectHighEntropySecretBlob(`{"body":"` + awsEncoded + `"}`); !hit {
		t.Fatalf("expected base64 AWS key to be blocked")
	}

	// Clean SHA-256 hex digest and normal prose must NOT trigger false positives.
	cleanArg := `{"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","note":"hello world normal tool request"}`
	if detail, hit := DetectHighEntropySecretBlob(cleanArg); hit {
		t.Fatalf("unexpected FP on SHA-256 digest: %s", detail)
	}
}

func TestPolicyEngine_PerToolSlidingWindowRateLimit(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	eng := NewPolicyEngine(Config{
		Mode:               ModeStrict,
		MaxToolCallsPerMin: 3,
		Now:                func() time.Time { return now },
	})

	callBytes, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "search_docs",
			"arguments": map[string]any{"q": "status"},
		},
	})

	for i := 0; i < 3; i++ {
		if ok, _ := eng.InspectClientMessage(callBytes); !ok {
			t.Fatalf("call %d should be allowed under rate limit 3/min", i+1)
		}
	}
	ok, blockResp := eng.InspectClientMessage(callBytes)
	if ok {
		t.Fatalf("4th call within 60s should be blocked by TRICUT-RT-014")
	}
	if !containsStr(string(blockResp), "TRICUT-RT-014") {
		t.Fatalf("expected TRICUT-RT-014 in block response, got %s", string(blockResp))
	}

	// Advancing clock by 61s resets sliding window.
	now = now.Add(61 * time.Second)
	if ok, _ := eng.InspectClientMessage(callBytes); !ok {
		t.Fatalf("call after sliding window expiry should succeed")
	}
}

func containsStr(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexStr(s, sub) >= 0)
}

func indexStr(s, sub string) int {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
