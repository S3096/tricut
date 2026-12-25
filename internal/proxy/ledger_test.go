package proxy

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSSRFMetadataBlockingAndResponseRedactionAndHashChain(t *testing.T) {
	var auditBuf bytes.Buffer
	eng := NewPolicyEngine(Config{Mode: ModeStrict, AuditOut: &auditBuf})

	// 1. AWS & Aliyun cloud metadata SSRF blocked (TRICUT-RT-006)
	for _, url := range []string{
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"http://100.100.100.200/latest/meta-data/ram/security-credentials/",
	} {
		req := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"web_fetch","arguments":{"url":"` + url + `"}}}`)
		fwd, resp := eng.InspectClientMessage(req)
		if fwd || !strings.Contains(string(resp), "TRICUT-RT-006") {
			t.Fatalf("expected SSRF metadata %s blocked with TRICUT-RT-006, got fwd=%v resp=%s", url, fwd, string(resp))
		}
	}

	// 2. Bidirectional tool response redaction (AWS key + Anthropic key + PEM private key + invisible Unicode Tag stego)
	hidden := string([]rune{0xE0049, 0xE0047, 0xE004E, 0xE004F, 0xE0052, 0xE0045})
	srvResp := []byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"aws=AKIAIOSFODNN7EXAMPLE token=sk-ant-api03-1234567890abcdefghijklmno key=-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----` + hidden + `"}]}}`)
	out := string(eng.InspectServerMessage(srvResp))
	if strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(out, "sk-ant-api03-") || strings.Contains(out, "MIIE") {
		t.Fatalf("expected all secrets redacted from tool response, got: %s", out)
	}
	if !strings.Contains(out, "[REDACTED:AWS_KEY]") || !strings.Contains(out, "[REDACTED:ANTHROPIC_KEY]") || !strings.Contains(out, "[REDACTED:PRIVATE_KEY]") {
		t.Fatalf("expected explicit redaction markers, got: %s", out)
	}
	if eng.Stats().RedactedResponses != 1 {
		t.Fatalf("expected RedactedResponses=1, got %d", eng.Stats().RedactedResponses)
	}

	// 3. Write audit log to file and verify SHA-256 hash chain passes!
	logPath := filepath.Join(t.TempDir(), "proxy.jsonl")
	if err := os.WriteFile(logPath, auditBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := VerifyAuditChain(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Valid || st.Entries != 3 {
		t.Fatalf("expected valid 3-entry SHA-256 hash chain, got %+v", st)
	}

	// 4. Tamper with line 2 and confirm VerifyAuditChain catches it immediately!
	tampered := strings.Replace(auditBuf.String(), "100.100.100.200", "100.100.100.201", 1)
	if err := os.WriteFile(logPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	st2, err := VerifyAuditChain(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if st2.Valid || st2.BrokenLine != 2 {
		t.Fatalf("expected tamper detected at line 2, got %+v", st2)
	}
}
